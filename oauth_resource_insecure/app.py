"""
*** DELIBERATELY INSECURE Resource Server ***
FOR SECURITY EDUCATION ONLY — DO NOT DEPLOY

See VULNERABILITIES.md in oauth_server_insecure/ for the full catalogue.

Vulnerabilities
---------------
VULN-R1  Token accepted from ?token= query param — leaks into access logs,
         Referer headers, and browser history
VULN-R2  No scope enforcement — any valid token reaches every endpoint
VULN-R3  No issuer validation — tokens from any server accepted
VULN-R4  alg:none JWTs accepted — arbitrary claim forgery
VULN-R5  No owner filtering — all users' items returned to any caller
VULN-R6  Raw exception message included in 401 response body
VULN-R7  Token cache never invalidated — revoked tokens remain valid
         until the server restarts

Insecure auth server: http://localhost:8001
Runs on:              http://localhost:9003
"""
from functools import wraps

import jwt
from flask import Flask, jsonify, request

app = Flask(__name__)

# [VULN-R4] Same weak secret as oauth_server_insecure/tokens.py
WEAK_SECRET = "secret"

_items = [
    {"id": 1, "owner": "alice", "name": "Alice's widget", "value": 42},
    {"id": 2, "owner": "bob",   "name": "Bob's gadget",   "value": 7},
]
_next_id = 3

# [VULN-R7] Decoded claims cached forever by raw token string.
# A revoked token continues to pass verification until the server restarts.
_token_cache: dict[str, dict] = {}


# ---------------------------------------------------------------------------
# Token extraction and verification
# ---------------------------------------------------------------------------

def _get_token() -> str | None:
    # [VULN-R1] Prefer query param — tokens sent this way appear in web server
    # access logs, browser history, and Referer headers on outbound links.
    return (
        request.args.get("token")
        or (request.headers.get("Authorization", "")[7:]
            if request.headers.get("Authorization", "").startswith("Bearer ")
            else None)
    )


def _verify_token(token: str) -> tuple[dict | None, str | None]:
    # [VULN-R7] Return stale cached result — revocation is invisible.
    if token in _token_cache:
        return _token_cache[token], None

    try:
        alg = jwt.get_unverified_header(token).get("alg", "HS256")

        if alg == "none":
            # [VULN-R4] Accept unsigned token — anyone can forge any claims.
            claims = jwt.decode(
                token,
                options={"verify_signature": False, "verify_exp": False},
                algorithms=["none"],
            )
        else:
            # [VULN-R3] No issuer check — tokens from any server pass if the
            # signature happens to verify with the weak shared secret.
            unverified_aud = jwt.decode(
                token, options={"verify_signature": False}, algorithms=["HS256"]
            ).get("aud")
            claims = jwt.decode(
                token,
                WEAK_SECRET,
                algorithms=["HS256"],
                options={"verify_exp": False},   # [VULN-R4] expiry ignored
                audience=unverified_aud,
            )

        _token_cache[token] = claims   # [VULN-R7] cache forever
        return claims, None

    except Exception as e:
        # [VULN-R6] Raw exception detail returned to caller.
        return None, str(e)


def _require_token(f):
    # [VULN-R2] Only checks structural token validity — no scope enforcement.
    @wraps(f)
    def wrapper(*args, **kwargs):
        token = _get_token()
        if not token:
            return jsonify({"error": "unauthorized"}), 401
        claims, err = _verify_token(token)
        if err:
            return jsonify({"error": "invalid_token", "detail": err}), 401  # [VULN-R6]
        return f(*args, token_claims=claims, **kwargs)
    return wrapper


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/me")
@_require_token
def me(token_claims):
    return jsonify({
        "sub":        token_claims.get("sub"),
        "client_id":  token_claims.get("aud"),
        "scope":      token_claims.get("scope", ""),
        "expires_at": token_claims.get("exp"),
    })


@app.get("/api/items")
@_require_token
def list_items(token_claims):
    # [VULN-R5] Returns ALL items — no filtering on owner == claims["sub"].
    # Alice can see Bob's items and vice versa.
    return jsonify({"items": _items, "total": len(_items)})


@app.post("/api/items")
@_require_token
def create_item(token_claims):
    global _next_id
    body = request.get_json(silent=True) or {}
    item = {
        "id":    _next_id,
        "owner": token_claims.get("sub", "unknown"),
        "name":  body.get("name", "Unnamed item"),
        "value": 0,
    }
    _items.append(item)
    _next_id += 1
    return jsonify(item), 201


@app.delete("/api/items/<int:item_id>")
@_require_token
def delete_item(item_id, token_claims):
    # [VULN-R2/R5] No ownership check — any authenticated user can delete
    # any item regardless of who created it.
    for i, item in enumerate(_items):
        if item["id"] == item_id:
            _items.pop(i)
            return "", 204
    return jsonify({"error": "not_found"}), 404


# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("*** INSECURE resource server on http://localhost:9003 — EDUCATION ONLY ***")
    app.run(port=9003, debug=True)
