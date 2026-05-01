"""
Insecure store — do not use in production.
"""
from dataclasses import dataclass, field
from typing import Optional

# [VULN-1] Sequential counter used to generate "tokens" — trivially enumerable.
_counter = 0

def generate_token(prefix: str = "tok") -> str:
    global _counter
    _counter += 1
    return f"{prefix}_{_counter:04d}"  # e.g. tok_0001, code_0003


@dataclass
class Client:
    client_id: str
    client_secret: str
    redirect_uris: list[str]
    scopes: list[str]
    name: str


@dataclass
class AuthCode:
    code: str
    client_id: str
    user_id: str
    redirect_uri: str
    scopes: list[str]
    code_challenge: Optional[str] = None
    # [VULN-4] No expiry field — codes live forever.


@dataclass
class RefreshToken:
    # [VULN-2] Raw token stored in plaintext — a DB dump leaks live tokens.
    raw_token: str
    # [VULN-10] No client_id stored — any client can use any refresh token.
    user_id: str
    scopes: list[str]
    # [VULN-4] No expires_at field — refresh tokens live forever.
    revoked: bool = False


CLIENTS: dict[str, Client] = {
    "demo-client": Client(
        client_id="demo-client",
        client_secret="demo-secret",
        redirect_uris=["http://localhost:9000/callback"],
        scopes=["read", "write", "profile"],
        name="Demo Application",
    ),
}

USERS: dict[str, dict] = {
    "alice": {"password": "password123", "name": "Alice", "email": "alice@example.com"},
    "bob":   {"password": "password456", "name": "Bob",   "email": "bob@example.com"},
}

# [VULN-3] Codes are stored but never deleted after use — reusable.
_auth_codes:     dict[str, AuthCode]     = {}
# [VULN-2] Plaintext refresh token as key.
_refresh_tokens: dict[str, RefreshToken] = {}


def store_auth_code(code: AuthCode) -> None:
    _auth_codes[code.code] = code


def get_auth_code(code: str) -> Optional[AuthCode]:
    # [VULN-3] Returns the code WITHOUT removing it — can be exchanged again.
    return _auth_codes.get(code)


def store_refresh_token(raw: str, user_id: str, scopes: list[str]) -> None:
    _refresh_tokens[raw] = RefreshToken(raw_token=raw, user_id=user_id, scopes=scopes)


def lookup_refresh_token(raw: str) -> Optional[RefreshToken]:
    return _refresh_tokens.get(raw)


def revoke_refresh_token(raw: str) -> bool:
    rt = _refresh_tokens.get(raw)
    if rt:
        rt.revoked = True
        return True
    return False


def all_refresh_tokens() -> dict:
    """[VULN-2] Debug endpoint exposes the full plaintext token store."""
    return {k: vars(v) for k, v in _refresh_tokens.items()}
