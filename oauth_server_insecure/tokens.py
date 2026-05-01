"""
Insecure token module — do not use in production.
"""
from typing import Optional
import time
import jwt

# [VULN-11] Hardcoded, short, guessable HMAC secret.
# An attacker can brute-force this offline against any captured JWT.
WEAK_SECRET = "secret"

ISSUER = "http://localhost:8001"
ACCESS_TOKEN_TTL = 900


def create_access_token(user_id: str, client_id: str, scopes: list[str]) -> str:
    now = int(time.time())
    payload = {
        "iss": ISSUER,
        "sub": user_id,
        "aud": client_id,
        "iat": now,
        # [VULN-4] Expiry is set but verify_access_token ignores it (see below).
        "exp": now + ACCESS_TOKEN_TTL,
        "scope": " ".join(scopes),
    }
    # [VULN-11] HS256 with weak secret — offline brute-forceable.
    return jwt.encode(payload, WEAK_SECRET, algorithm="HS256")


def verify_access_token(token: str) -> Optional[dict]:
    # [VULN-12] Accept alg:none — attacker can forge arbitrary claims with no key.
    # PyJWT >= 2.x rejects alg:none by default, so we explicitly re-enable it.
    try:
        header = jwt.get_unverified_header(token)
        alg = header.get("alg", "HS256")

        if alg == "none":
            # Decode without any verification.
            return jwt.decode(
                token,
                options={
                    "verify_signature": False,
                    "verify_exp": False,   # [VULN-4] Expiry ignored
                },
                algorithms=["none"],
            )

        return jwt.decode(
            token,
            WEAK_SECRET,
            algorithms=["HS256"],
            options={"verify_exp": False},  # [VULN-4] Expiry ignored
            audience=jwt.decode(
                token, options={"verify_signature": False}, algorithms=["HS256"]
            ).get("aud"),
        )
    except Exception:
        return None
