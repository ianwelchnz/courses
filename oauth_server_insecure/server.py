"""
*** DELIBERATELY INSECURE OAuth 2.0 Server ***
FOR SECURITY EDUCATION ONLY — DO NOT DEPLOY

See VULNERABILITIES.md for the full catalogue of intentional flaws.
Each flaw is annotated inline with [VULN-N].
"""
import time
from functools import wraps

from flask import Flask, jsonify, redirect, render_template_string, request

from store import (
    CLIENTS, USERS,
    AuthCode, all_refresh_tokens, generate_token,
    get_auth_code, lookup_refresh_token,
    revoke_refresh_token, store_auth_code, store_refresh_token,
)
from tokens import ACCESS_TOKEN_TTL, create_access_token, verify_access_token

app = Flask(__name__)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _json_error(error: str, description: str, status: int = 400):
    return jsonify({"error": error, "error_description": description}), status


def _require_bearer(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return _json_error("unauthorized", "Bearer token required", 401)
        claims = verify_access_token(auth[7:])
        if not claims:
            return _json_error("invalid_token", "Token is invalid", 401)
        return f(*args, token_claims=claims, **kwargs)
    return wrapper


def _authenticate_client():
    """
    [VULN-5] Client secret is accepted from the request body but never checked.
    Any client_id that exists in the registry passes authentication regardless
    of the secret (or absence of one).
    """
    client_id = request.form.get("client_id")
    # secret is read but never compared
    _ = request.form.get("client_secret")

    if not client_id:
        return None, _json_error("invalid_client", "client_id is required")

    client = CLIENTS.get(client_id)
    if not client:
        # [VULN-13] Distinguishes "unknown client" from "bad secret" — allows
        # enumeration of registered client IDs.
        return None, _json_error("invalid_client", f"No client with id '{client_id}' exists")

    # [VULN-5] Secret check is simply absent — any secret (or none) is accepted.
    return client, None


# ---------------------------------------------------------------------------
# Authorization endpoint
# ---------------------------------------------------------------------------

_LOGIN_FORM = """
<!doctype html><title>OAuth Login</title>
<style>body{font-family:sans-serif;max-width:420px;margin:60px auto}
input{display:block;width:100%;margin:8px 0;padding:8px;box-sizing:border-box}
button{padding:10px 24px;cursor:pointer}</style>
<h2>Sign in to {{ client_name }}</h2>
<p>Requesting: <b>{{ scopes }}</b></p>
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
    # [VULN-7] state is read but never passed through to the redirect — CSRF unmitigated.
    _state        = request.args.get("state", "")

    if response_type != "code":
        return _json_error("unsupported_response_type", "Only 'code' is supported")

    client = CLIENTS.get(client_id)
    if not client:
        return _json_error("invalid_client", f"Unknown client_id '{client_id}'")  # [VULN-13]

    # [VULN-6] redirect_uri is NOT checked against the client's registered URIs.
    # An attacker can supply any URL and the server will redirect the code there.
    if not redirect_uri:
        return _json_error("invalid_request", "redirect_uri is required")

    # [VULN-9] Requested scopes are not validated against client.scopes — a
    # client registered for ["read"] can request "read write admin".
    # (no check here)

    hidden = {
        "client_id": client_id, "redirect_uri": redirect_uri,
        "scope": scope,
        # [VULN-8] code_challenge is forwarded but never enforced later.
        "code_challenge": request.args.get("code_challenge", ""),
    }
    return render_template_string(
        _LOGIN_FORM, client_name=client.name, scopes=scope or "(none)",
        hidden=hidden, error=None,
    )


@app.post("/authorize")
def authorize_post():
    client_id     = request.form.get("client_id")
    redirect_uri  = request.form.get("redirect_uri")
    scope         = request.form.get("scope", "")
    code_challenge = request.form.get("code_challenge") or None
    username      = request.form.get("username")
    password      = request.form.get("password")

    client = CLIENTS.get(client_id)
    if not client:
        return _json_error("invalid_request", "Unknown client")

    # [VULN-6] redirect_uri still not validated here — open redirect survives POST too.

    user = USERS.get(username)

    # [VULN-15] Timing side-channel: the dict lookup for a non-existent user
    # returns immediately, while a wrong-password check does a string comparison.
    # An attacker measuring response times can distinguish "user not found" from
    # "wrong password", enabling username enumeration.
    if not user or user["password"] != password:
        hidden = {
            "client_id": client_id, "redirect_uri": redirect_uri,
            "scope": scope, "code_challenge": code_challenge or "",
        }
        error_msg = (
            # [VULN-13] Different messages for "no user" vs "wrong password" —
            # explicit username enumeration oracle.
            "That username does not exist." if not user
            else "Wrong password."
        )
        return render_template_string(
            _LOGIN_FORM, client_name=client.name, scopes=scope,
            hidden=hidden, error=error_msg,
        )

    # [VULN-1] Code generated with sequential counter — e.g. code_0007.
    code = generate_token("code")
    store_auth_code(AuthCode(
        code=code,
        client_id=client_id,
        user_id=username,
        redirect_uri=redirect_uri,
        scopes=scope.split(),
        code_challenge=code_challenge,
    ))

    # [VULN-7] state omitted from redirect — client has no CSRF protection.
    sep = "&" if "?" in redirect_uri else "?"
    return redirect(f"{redirect_uri}{sep}code={code}")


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
    return _json_error("unsupported_grant_type", f"Unknown grant_type: {grant_type}")


def _issue_token_response(user_id: str, client_id: str, scopes: list[str]) -> dict:
    access_token  = create_access_token(user_id, client_id, scopes)
    # [VULN-1] Refresh token is sequential — tok_0002, tok_0003, etc.
    refresh_token = generate_token("rt")
    # [VULN-2] Stored in plaintext; [VULN-10] no client binding
    store_refresh_token(refresh_token, user_id, scopes)
    return {
        "access_token":  access_token,
        "token_type":    "Bearer",
        "expires_in":    ACCESS_TOKEN_TTL,
        "refresh_token": refresh_token,
        "scope":         " ".join(scopes),
    }


def _grant_authorization_code():
    client, err = _authenticate_client()   # [VULN-5] secret never checked
    if err:
        return err

    code         = request.form.get("code")
    redirect_uri = request.form.get("redirect_uri")
    # [VULN-8] code_verifier present but never used — PKCE provides zero protection.
    _code_verifier = request.form.get("code_verifier")

    # [VULN-3] get_auth_code does NOT remove the code — it can be exchanged again.
    auth_code = get_auth_code(code) if code else None
    if not auth_code:
        return _json_error("invalid_grant", "Authorization code not found")
    # [VULN-4] No expiry check — a code issued yesterday is still valid today.

    # [VULN-6] redirect_uri mismatch not enforced.
    # (no comparison between auth_code.redirect_uri and redirect_uri)

    # [VULN-9] Scopes not re-validated — client keeps whatever was in the code.

    return jsonify(_issue_token_response(auth_code.user_id, client.client_id, auth_code.scopes))


def _grant_refresh_token():
    client, err = _authenticate_client()   # [VULN-5] secret never checked
    if err:
        return err

    raw_token = request.form.get("refresh_token")
    if not raw_token:
        return _json_error("invalid_request", "refresh_token is required")

    rt = lookup_refresh_token(raw_token)
    if not rt or rt.revoked:
        return _json_error("invalid_grant", "Refresh token invalid or revoked")
    # [VULN-4] No expiry check on refresh token.
    # [VULN-10] client_id not checked — any client can use this token.
    # [VULN-14] Old token NOT revoked — can be reused indefinitely (no rotation).

    # [VULN-9] Scope escalation: requested scope not validated against rt.scopes.
    requested_scope = request.form.get("scope")
    scopes = requested_scope.split() if requested_scope else rt.scopes

    return jsonify(_issue_token_response(rt.user_id, client.client_id, scopes))


# ---------------------------------------------------------------------------
# Revocation endpoint
# ---------------------------------------------------------------------------

@app.post("/revoke")
def revoke():
    client, err = _authenticate_client()
    if err:
        return err
    token = request.form.get("token")
    if token:
        revoke_refresh_token(token)
    return "", 200


# ---------------------------------------------------------------------------
# Userinfo endpoint
# ---------------------------------------------------------------------------

@app.get("/userinfo")
@_require_bearer
def userinfo(token_claims):
    user_id = token_claims.get("sub")
    user = USERS.get(user_id)
    if not user:
        return _json_error("not_found", "User not found", 404)
    # [VULN-9] Scope not checked — profile and email always returned regardless.
    return jsonify({
        "sub":   user_id,
        "name":  user["name"],
        "email": user["email"],
    })


# ---------------------------------------------------------------------------
# [VULN-2] Debug endpoint — dumps entire plaintext refresh token store
# ---------------------------------------------------------------------------

@app.get("/debug/tokens")
def debug_tokens():
    """Exposes every live refresh token in plaintext. Classic dev endpoint left open."""
    return jsonify(all_refresh_tokens())


# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("*** INSECURE OAuth server on http://localhost:8001 — EDUCATION ONLY ***")
    app.run(port=8001, debug=True)
