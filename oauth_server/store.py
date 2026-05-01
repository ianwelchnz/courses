"""
In-memory store for clients, authorization codes, and refresh tokens.
Replace with a database in production.
"""
import hashlib
import secrets
import time
from dataclasses import dataclass, field
from typing import Optional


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
    code_challenge: Optional[str]      # PKCE: S256 hash of verifier
    expires_at: float = field(default_factory=lambda: time.time() + 600)

    def is_expired(self) -> bool:
        return time.time() > self.expires_at


@dataclass
class RefreshToken:
    token_hash: str          # SHA-256 of the raw token — never store plaintext
    client_id: str
    user_id: str
    scopes: list[str]
    expires_at: float
    revoked: bool = False

    def is_valid(self) -> bool:
        return not self.revoked and time.time() < self.expires_at


# --- Pre-registered clients -------------------------------------------------

CLIENTS: dict[str, Client] = {
    "demo-client": Client(
        client_id="demo-client",
        client_secret="demo-secret",
        redirect_uris=["http://localhost:9000/callback"],
        scopes=["read", "write", "profile"],
        name="Demo Application",
    ),
    "pkce-client": Client(
        client_id="pkce-client",
        client_secret="",          # public client — no secret
        redirect_uris=["http://localhost:9000/callback"],
        scopes=["read", "profile"],
        name="PKCE-Only Client",
    ),
}

# Simulated user database
USERS: dict[str, dict] = {
    "alice": {"password": "password123", "name": "Alice", "email": "alice@example.com"},
    "bob":   {"password": "password456", "name": "Bob",   "email": "bob@example.com"},
}

# Runtime stores (reset on server restart — use a DB in production)
_auth_codes:     dict[str, AuthCode]     = {}
_refresh_tokens: dict[str, RefreshToken] = {}   # keyed by token_hash


# --- Helpers ----------------------------------------------------------------

def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def store_auth_code(code: AuthCode) -> None:
    _auth_codes[code.code] = code


def pop_auth_code(code: str) -> Optional[AuthCode]:
    """Return and remove the code (single-use)."""
    return _auth_codes.pop(code, None)


def store_refresh_token(raw_token: str, client_id: str, user_id: str,
                        scopes: list[str], ttl_seconds: int) -> None:
    h = _hash(raw_token)
    _refresh_tokens[h] = RefreshToken(
        token_hash=h,
        client_id=client_id,
        user_id=user_id,
        scopes=scopes,
        expires_at=time.time() + ttl_seconds,
    )


def lookup_refresh_token(raw_token: str) -> Optional[RefreshToken]:
    return _refresh_tokens.get(_hash(raw_token))


def revoke_refresh_token(raw_token: str) -> bool:
    rt = _refresh_tokens.get(_hash(raw_token))
    if rt:
        rt.revoked = True
        return True
    return False


def generate_token(n_bytes: int = 32) -> str:
    return secrets.token_urlsafe(n_bytes)
