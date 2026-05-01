"""
Minimal OAuth 2.0 Authorization Server with Refresh Tokens
===========================================================
Endpoints
---------
GET  /authorize          — show login + consent form
POST /authorize          — submit credentials, issue auth code
POST /token              — exchange code or refresh token for tokens
POST /revoke             — revoke a refresh token
POST /introspect         — inspect a token (for resource servers)
GET  /userinfo           — protected resource (requires Bearer token)
GET  /jwks               — public key set (for RS256 verification)

Supported grant types
---------------------
- authorization_code  (with optional PKCE / S256)
- refresh_token       (with rotation — old token is invalidated on use)
- client_credentials  (machine-to-machine, no user involved)
"""
import base64
import hashlib
import time
from functools import wraps

from flask import Flask, jsonify, redirect, render_template_string, request, url_for

from store import (
    CLIENTS, USERS,
    AuthCode, generate_token,
    lookup_refresh_token, pop_auth_code,
    revoke_refresh_token, store_auth_code, store_refresh_token,
)
from tokens import (
    ACCESS_TOKEN_TTL, PUBLIC_KEY_PEM, REFRESH_TOKEN_TTL,
    create_access_token, verify_access_token,
)

app = Flask(__name__)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _json_error(error: str, description: str, status: int = 400):
    return jsonify({"error": error, "error_description": description}), status


def _require_bearer(f):
    """Decorator: validate Bearer token and inject `token_claims` kwarg."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return _json_error("unauthorized", "Bearer token required", 401)
        claims = verify_access_token(auth[7:])
        if not claims:
            return _json_error("invalid_token", "Token is invalid or expired", 401)
        return f(*args, token_claims=claims, **kwargs)
    return wrapper


def _authenticate_client():
    """
    Return (Client, error_response) from HTTP Basic or request body.
    Public clients (no secret) only need client_id.
    """
    client_id = client_secret = None

    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Basic "):
        try:
            decoded = base64.b64decode(auth_header[6:]).decode()
            client_id, client_secret = decoded.split(":", 1)
        except Exception:
            return None, _json_error("invalid_client", "Malformed Basic credentials")
    else:
        client_id     = request.form.get("client_id")
        client_secret = request.form.get("client_secret", "")

    if not client_id:
        return None, _json_error("invalid_client", "client_id is required")

    client = CLIENTS.get(client_id)
    if not client:
        return None, _json_error("invalid_client", "Unknown client")

    # Public clients have an empty secret; confidential clients must match.
    if client.client_secret and client.client_secret != client_secret:
        return None, _json_error("invalid_client", "Bad client credentials")

    return client, None


def _s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


# ---------------------------------------------------------------------------
# Authorization endpoint
# ---------------------------------------------------------------------------

_LOGIN_FORM = """
<!doctype html>
<title>OAuth Login</title>
<style>body{font-family:sans-serif;max-width:420px;margin:60px auto}
input{display:block;width:100%;margin:8px 0;padding:8px;box-sizing:border-box}
button{padding:10px 24px;cursor:pointer}</style>
<h2>Sign in to {{ client_name }}</h2>
<p>The app is requesting access to: <b>{{ scopes }}</b></p>
<form method="POST">
  {% for k,v in hidden.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
  <input type="text"     name="username" placeholder="Username" required>
  <input type="password" name="password" placeholder="Password" required>
  {% if error %}<p style="color:red">{{ error }}</p>{% endif %}
  <button type="submit">Authorize</button>
</form>
"""


@app.get("/authorize")
def authorize_get():
    client_id     = request.args.get("client_id")
    redirect_uri  = request.args.get("redirect_uri")
    response_type = request.args.get("response_type")
    scope         = request.args.get("scope", "")
    state         = request.args.get("state", "")
    code_challenge        = request.args.get("code_challenge")
    code_challenge_method = request.args.get("code_challenge_method")

    if response_type != "code":
        return _json_error("unsupported_response_type", "Only 'code' is supported")

    client = CLIENTS.get(client_id)
    if not client:
        return _json_error("invalid_client", "Unknown client_id")
    if redirect_uri not in client.redirect_uris:
        return _json_error("invalid_request", "redirect_uri not registered")

    requested_scopes = scope.split()
    invalid = set(requested_scopes) - set(client.scopes)
    if invalid:
        return redirect(f"{redirect_uri}?error=invalid_scope&state={state}")

    if code_challenge_method and code_challenge_method != "S256":
        return _json_error("invalid_request", "Only S256 PKCE is supported")

    hidden = {
        "client_id": client_id, "redirect_uri": redirect_uri,
        "scope": scope, "state": state,
        "code_challenge": code_challenge or "",
    }
    return render_template_string(
        _LOGIN_FORM,
        client_name=client.name,
        scopes=scope or "(none)",
        hidden=hidden,
        error=None,
    )


@app.post("/authorize")
def authorize_post():
    client_id    = request.form.get("client_id")
    redirect_uri = request.form.get("redirect_uri")
    scope        = request.form.get("scope", "")
    state        = request.form.get("state", "")
    code_challenge = request.form.get("code_challenge") or None
    username     = request.form.get("username")
    password     = request.form.get("password")

    client = CLIENTS.get(client_id)
    if not client or redirect_uri not in client.redirect_uris:
        return _json_error("invalid_request", "Bad client or redirect_uri")

    user = USERS.get(username)
    if not user or user["password"] != password:
        hidden = {
            "client_id": client_id, "redirect_uri": redirect_uri,
            "scope": scope, "state": state, "code_challenge": code_challenge or "",
        }
        return render_template_string(
            _LOGIN_FORM,
            client_name=client.name,
            scopes=scope,
            hidden=hidden,
            error="Invalid username or password.",
        )

    code = generate_token(16)
    store_auth_code(AuthCode(
        code=code,
        client_id=client_id,
        user_id=username,
        redirect_uri=redirect_uri,
        scopes=scope.split(),
        code_challenge=code_challenge,
    ))

    sep = "&" if "?" in redirect_uri else "?"
    return redirect(f"{redirect_uri}{sep}code={code}&state={state}")


# ---------------------------------------------------------------------------
# Token endpoint
# ---------------------------------------------------------------------------

@app.post("/token")
def token():
    grant_type = request.form.get("grant_type")

    if grant_type == "authorization_code":
        return _grant_authorization_code()
    if grant_type == "refresh_token":
        return _grant_refresh_token()
    if grant_type == "client_credentials":
        return _grant_client_credentials()

    return _json_error("unsupported_grant_type", f"Unknown grant_type: {grant_type}")


def _issue_token_response(user_id: str, client_id: str, scopes: list[str]) -> dict:
    """Create an access token + a fresh refresh token, persist the refresh token."""
    access_token  = create_access_token(user_id, client_id, scopes)
    refresh_token = generate_token(32)
    store_refresh_token(refresh_token, client_id, user_id, scopes, REFRESH_TOKEN_TTL)
    return {
        "access_token":  access_token,
        "token_type":    "Bearer",
        "expires_in":    ACCESS_TOKEN_TTL,
        "refresh_token": refresh_token,
        "scope":         " ".join(scopes),
    }


def _grant_authorization_code():
    client, err = _authenticate_client()
    if err:
        return err

    code         = request.form.get("code")
    redirect_uri = request.form.get("redirect_uri")
    code_verifier = request.form.get("code_verifier")

    auth_code = pop_auth_code(code) if code else None
    if not auth_code:
        return _json_error("invalid_grant", "Authorization code not found or already used")
    if auth_code.is_expired():
        return _json_error("invalid_grant", "Authorization code expired")
    if auth_code.client_id != client.client_id:
        return _json_error("invalid_grant", "Code was not issued to this client")
    if auth_code.redirect_uri != redirect_uri:
        return _json_error("invalid_grant", "redirect_uri mismatch")

    # PKCE verification
    if auth_code.code_challenge:
        if not code_verifier:
            return _json_error("invalid_grant", "code_verifier required for PKCE")
        if _s256(code_verifier) != auth_code.code_challenge:
            return _json_error("invalid_grant", "PKCE verification failed")

    return jsonify(_issue_token_response(auth_code.user_id, client.client_id, auth_code.scopes))


def _grant_refresh_token():
    client, err = _authenticate_client()
    if err:
        return err

    raw_token = request.form.get("refresh_token")
    if not raw_token:
        return _json_error("invalid_request", "refresh_token is required")

    rt = lookup_refresh_token(raw_token)
    if not rt or not rt.is_valid():
        return _json_error("invalid_grant", "Refresh token is invalid, expired, or revoked")
    if rt.client_id != client.client_id:
        return _json_error("invalid_grant", "Refresh token was not issued to this client")

    # --- Refresh token rotation: invalidate old token before issuing new ---
    revoke_refresh_token(raw_token)

    # Optional scope downgrade: client may request a subset
    requested_scope = request.form.get("scope")
    if requested_scope:
        requested = set(requested_scope.split())
        if not requested.issubset(set(rt.scopes)):
            return _json_error("invalid_scope", "Cannot expand scope via refresh")
        scopes = list(requested)
    else:
        scopes = rt.scopes

    return jsonify(_issue_token_response(rt.user_id, client.client_id, scopes))


def _grant_client_credentials():
    """Machine-to-machine: no user context, no refresh token."""
    client, err = _authenticate_client()
    if err:
        return err

    scope = request.form.get("scope", "")
    scopes = scope.split() if scope else client.scopes

    invalid = set(scopes) - set(client.scopes)
    if invalid:
        return _json_error("invalid_scope", f"Scopes not allowed: {invalid}")

    access_token = create_access_token("", client.client_id, scopes)
    return jsonify({
        "access_token": access_token,
        "token_type":   "Bearer",
        "expires_in":   ACCESS_TOKEN_TTL,
        "scope":        " ".join(scopes),
    })


# ---------------------------------------------------------------------------
# Revocation endpoint  (RFC 7009)
# ---------------------------------------------------------------------------

@app.post("/revoke")
def revoke():
    client, err = _authenticate_client()
    if err:
        return err

    token      = request.form.get("token")
    token_hint = request.form.get("token_type_hint", "refresh_token")

    if not token:
        return _json_error("invalid_request", "token is required")

    # Per RFC 7009 the server MUST return 200 even if the token is unknown.
    if token_hint != "access_token":
        revoke_refresh_token(token)

    return "", 200


# ---------------------------------------------------------------------------
# Introspection endpoint  (RFC 7662)
# ---------------------------------------------------------------------------

@app.post("/introspect")
def introspect():
    client, err = _authenticate_client()
    if err:
        return err

    token      = request.form.get("token")
    token_hint = request.form.get("token_type_hint", "access_token")

    if not token:
        return _json_error("invalid_request", "token is required")

    if token_hint == "refresh_token":
        rt = lookup_refresh_token(token)
        if rt and rt.is_valid():
            return jsonify({
                "active":     True,
                "client_id":  rt.client_id,
                "username":   rt.user_id,
                "scope":      " ".join(rt.scopes),
                "exp":        int(rt.expires_at),
                "token_type": "refresh_token",
            })
        return jsonify({"active": False})

    # Access token
    claims = verify_access_token(token)
    if claims:
        return jsonify({
            "active":     True,
            "sub":        claims["sub"],
            "client_id":  claims["aud"],
            "scope":      claims.get("scope", ""),
            "exp":        claims["exp"],
            "iat":        claims["iat"],
            "iss":        claims["iss"],
            "token_type": "access_token",
        })
    return jsonify({"active": False})


# ---------------------------------------------------------------------------
# Userinfo endpoint  (OIDC-style protected resource)
# ---------------------------------------------------------------------------

@app.get("/userinfo")
@_require_bearer
def userinfo(token_claims):
    user_id = token_claims.get("sub")
    user = USERS.get(user_id)
    if not user:
        return _json_error("not_found", "User not found", 404)
    scopes = set(token_claims.get("scope", "").split())
    resp = {"sub": user_id}
    if "profile" in scopes:
        resp["name"] = user["name"]
    if "email" in scopes:
        resp["email"] = user["email"]
    return jsonify(resp)


# ---------------------------------------------------------------------------
# JWKS endpoint  (for external RS256 verification)
# ---------------------------------------------------------------------------

@app.get("/jwks")
def jwks():
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
    from tokens import _public_key
    import base64, struct

    pub: RSAPublicKey = _public_key
    nums = pub.public_key().public_numbers() if hasattr(pub, "public_key") else pub.public_numbers()

    def _b64(n: int, length: int = 256) -> str:
        return base64.urlsafe_b64encode(
            n.to_bytes(length, "big")
        ).rstrip(b"=").decode()

    from tokens import KEY_ID
    return jsonify({
        "keys": [{
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": KEY_ID,
            "n":   _b64(nums.n, 256),
            "e":   _b64(nums.e, 3),
        }]
    })


# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("OAuth server running on http://localhost:8000")
    print("Pre-registered clients: demo-client, pkce-client")
    print("Pre-registered users:   alice / password123 ,  bob / password456")
    app.run(port=8000, debug=True)
