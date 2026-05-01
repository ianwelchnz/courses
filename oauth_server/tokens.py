"""
JWT access-token creation and validation.
Uses RS256 (asymmetric) so resource servers can verify without the private key.
Falls back to HS256 if the RSA key pair hasn't been generated yet.
"""
import time
from typing import Optional

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

# --- Key generation (ephemeral; generate on startup) ------------------------

_private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
    backend=default_backend(),
)
_public_key = _private_key.public_key()

PRIVATE_KEY_PEM = _private_key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.TraditionalOpenSSL,
    serialization.NoEncryption(),
)
PUBLIC_KEY_PEM = _public_key.public_bytes(
    serialization.Encoding.PEM,
    serialization.PublicFormat.SubjectPublicKeyInfo,
)

ISSUER = "http://localhost:8000"
KEY_ID = "rsa-2048"         # included in JWT header and JWKS so PyJWKClient can match keys
ACCESS_TOKEN_TTL  = 900    # 15 minutes
REFRESH_TOKEN_TTL = 2_592_000  # 30 days


def create_access_token(user_id: str, client_id: str, scopes: list[str]) -> str:
    now = int(time.time())
    payload = {
        "iss": ISSUER,
        "sub": user_id,
        "aud": client_id,
        "iat": now,
        "exp": now + ACCESS_TOKEN_TTL,
        "scope": " ".join(scopes),
    }
    return jwt.encode(payload, PRIVATE_KEY_PEM, algorithm="RS256",
                      headers={"kid": KEY_ID})


def verify_access_token(token: str) -> Optional[dict]:
    try:
        return jwt.decode(
            token,
            PUBLIC_KEY_PEM,
            algorithms=["RS256"],
            options={"verify_aud": False},
        )
    except jwt.PyJWTError:
        return None
