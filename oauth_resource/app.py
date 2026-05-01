"""
OAuth 2.0 Resource Server
=========================
Validates RS256 Bearer tokens by fetching the auth server's public key from
its JWKS endpoint. No round-trip to the auth server per request — the JWT is
verified locally once the public key is cached.

Endpoints
---------
GET  /api/me            — token claims (any valid token)
GET  /api/items         — list caller's items  (requires scope: read)
POST /api/items         — create an item       (requires scope: write)
DELETE /api/items/<id>  — delete own item      (requires scope: write)

Auth server: http://localhost:8000
Runs on:     http://localhost:9001
"""
from functools import wraps

import jwt
from jwt import PyJWKClient
from flask import Flask, jsonify, request

app = Flask(__name__)

# Fetches and caches the RS256 public key from the auth server's JWKS endpoint.
# The existing /jwks response has no "kid" field; PyJWT matches on key_id=None==None
# so the first (only) key is always returned without any patch needed.
jwks_client = PyJWKClient("http://localhost:8000/jwks")

_items = [
    {"id": 1, "owner": "alice", "name": "Alice's widget", "value": 42},
    {"id": 2, "owner": "bob",   "name": "Bob's gadget",   "value": 7},
]
_next_id = 3


# ---------------------------------------------------------------------------
# Authorization decorator
# ---------------------------------------------------------------------------

def require_token(*required_scopes):
    """Validate Bearer token and enforce scopes. Injects `claims` kwarg into route."""
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            auth = request.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                return jsonify({"error": "unauthorized",
                                "error_description": "Bearer token required"}), 401
            token = auth[7:]
            try:
                signing_key = jwks_client.get_signing_key_from_jwt(token)
                claims = jwt.decode(
                    token,
                    signing_key,
                    algorithms=["RS256"],
                    # aud is set to the client_id string, not this resource server's URL.
                    options={"verify_aud": False},
                )
            except jwt.ExpiredSignatureError:
                return jsonify({"error": "token_expired",
                                "error_description": "Access token has expired"}), 401
            except jwt.PyJWTError as e:
                return jsonify({"error": "invalid_token",
                                "error_description": str(e)}), 401

            token_scopes = set(claims.get("scope", "").split())
            for s in required_scopes:
                if s not in token_scopes:
                    return jsonify({
                        "error": "insufficient_scope",
                        "required": s,
                        "granted": list(token_scopes),
                    }), 403

            return f(*args, claims=claims, **kwargs)
        return wrapper
    return decorator


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/me")
@require_token()
def me(claims):
    return jsonify({
        "sub":        claims["sub"],
        "client_id":  claims.get("aud"),
        "scope":      claims.get("scope", ""),
        "expires_at": claims.get("exp"),
    })


@app.get("/api/items")
@require_token("read")
def list_items(claims):
    user  = claims["sub"]
    owned = [i for i in _items if i["owner"] == user]
    return jsonify({"items": owned, "total": len(owned)})


@app.post("/api/items")
@require_token("write")
def create_item(claims):
    global _next_id
    body = request.get_json(silent=True) or {}
    item = {"id": _next_id, "owner": claims["sub"],
            "name": body.get("name", "Unnamed item"), "value": 0}
    _items.append(item)
    _next_id += 1
    return jsonify(item), 201


@app.delete("/api/items/<int:item_id>")
@require_token("write")
def delete_item(item_id, claims):
    for i, item in enumerate(_items):
        if item["id"] == item_id:
            if item["owner"] != claims["sub"]:
                return jsonify({"error": "forbidden",
                                "error_description": "You don't own this item"}), 403
            _items.pop(i)
            return "", 204
    return jsonify({"error": "not_found"}), 404


# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("Secure resource server on http://localhost:9001")
    app.run(port=9001, debug=True)
