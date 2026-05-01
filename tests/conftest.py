"""
Shared helpers and configuration for the OAuth assignment test suite.

Server URLs are configurable via environment variables.
Default to the *insecure* stack so students can see which tests fail
before they start fixing things, then point at their fixed servers to
verify everything passes.

    AUTH_BASE     (default: http://localhost:8001)
    RESOURCE_BASE (default: http://localhost:9003)
    CLIENT_BASE   (default: http://localhost:9002)

To run against the secure reference implementation:
    AUTH_BASE=http://localhost:8000 \
    RESOURCE_BASE=http://localhost:9001 \
    CLIENT_BASE=http://localhost:9000 \
    pytest tests/
"""
import base64
import hashlib
import json
import os
import secrets
import time
import urllib.parse

import jwt
import pytest
import requests

# ---------------------------------------------------------------------------
# Server URLs
# ---------------------------------------------------------------------------

AUTH_BASE     = os.environ.get("AUTH_BASE",     "http://localhost:8001")
RESOURCE_BASE = os.environ.get("RESOURCE_BASE", "http://localhost:9003")
CLIENT_BASE   = os.environ.get("CLIENT_BASE",   "http://localhost:9002")

# These must match what is registered in the auth server's store.py
CLIENT_ID     = "demo-client"
CLIENT_SECRET = "demo-secret"
# The redirect URI registered for demo-client points at the *secure* client
# (port 9000). The insecure auth server ignores redirect_uri validation (VULN-6),
# so it also accepts port 9002. Tests drive the flow via AUTH_BASE directly,
# so we always claim this URI; the actual callback goes to CLIENT_BASE.
REDIRECT_URI  = f"{CLIENT_BASE}/callback"


# ---------------------------------------------------------------------------
# Connectivity pre-check
# ---------------------------------------------------------------------------

def pytest_configure(config):
    for label, url in [("auth", AUTH_BASE), ("resource", RESOURCE_BASE),
                       ("client", CLIENT_BASE)]:
        try:
            requests.get(url, timeout=1)
        except Exception:
            print(f"\n  WARNING: {label} server unreachable at {url}")


# ---------------------------------------------------------------------------
# PKCE helpers
# ---------------------------------------------------------------------------

def pkce_pair() -> tuple[str, str]:
    """Return (verifier, S256_challenge). Same formula as oauth_server/server.py::_s256."""
    verifier  = secrets.token_urlsafe(32)
    digest    = hashlib.sha256(verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return verifier, challenge


# ---------------------------------------------------------------------------
# Auth-flow helpers
# ---------------------------------------------------------------------------

def do_login(
    username: str,
    password: str,
    scope: str = "read write profile",
    code_challenge: str = "",
    state: str = "",
) -> str | None:
    """
    POST credentials to the auth server's /authorize form and return the
    authorization code extracted from the redirect, or None on failure.
    """
    r = requests.post(
        f"{AUTH_BASE}/authorize",
        data={
            "client_id":      CLIENT_ID,
            "redirect_uri":   REDIRECT_URI,
            "scope":          scope,
            "state":          state,
            "code_challenge": code_challenge,
            "username":       username,
            "password":       password,
        },
        allow_redirects=False,
        timeout=5,
    )
    if r.status_code not in (301, 302):
        return None
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(r.headers["Location"]).query)
    return qs.get("code", [None])[0]


def exchange_code(
    code: str,
    redirect_uri: str = REDIRECT_URI,
    code_verifier: str = "",
    client_secret: str = CLIENT_SECRET,
) -> requests.Response:
    """Exchange an authorization code for tokens. Returns the raw Response."""
    return requests.post(
        f"{AUTH_BASE}/token",
        data={
            "grant_type":    "authorization_code",
            "code":          code,
            "redirect_uri":  redirect_uri,
            "client_id":     CLIENT_ID,
            "client_secret": client_secret,
            "code_verifier": code_verifier,
        },
        timeout=5,
    )


def get_tokens(
    username: str,
    password: str,
    scope: str = "read write profile",
) -> tuple[str, str]:
    """
    Full auth-code flow. Returns (access_token, refresh_token).
    Raises AssertionError if either step fails — this is intentional so
    individual test failures are clearly attributed.
    """
    code = do_login(username, password, scope)
    assert code, f"Login failed for {username!r} — is the auth server running at {AUTH_BASE}?"
    r = exchange_code(code)
    assert r.status_code == 200, f"Token exchange failed ({r.status_code}): {r.text}"
    data = r.json()
    return data["access_token"], data.get("refresh_token", "")


def bearer(token: str) -> dict[str, str]:
    """Return an Authorization header dict for the given token."""
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# Token forgery helpers (used by security tests)
# ---------------------------------------------------------------------------

def forge_none_jwt(sub: str, scope: str = "read write") -> str:
    """Forge a JWT with alg:none — zero signature. Tests VULN-12 / VULN-R4."""
    hdr = base64.urlsafe_b64encode(
        json.dumps({"alg": "none", "typ": "JWT"}).encode()
    ).rstrip(b"=").decode()
    pay = base64.urlsafe_b64encode(json.dumps({
        "iss": "http://evil.example.com",
        "sub": sub, "aud": CLIENT_ID,
        "iat": int(time.time()), "exp": int(time.time()) + 9999,
        "scope": scope,
    }).encode()).rstrip(b"=").decode()
    return f"{hdr}.{pay}."


def forge_hs256_jwt(sub: str, scope: str, secret: str = "secret") -> str:
    """Sign a JWT with a known weak HS256 secret. Tests VULN-11 / VULN-R3."""
    return jwt.encode(
        {"iss": "http://evil.example.com", "sub": sub, "aud": CLIENT_ID,
         "iat": int(time.time()), "exp": int(time.time()) + 9999, "scope": scope},
        secret, algorithm="HS256",
    )


# ---------------------------------------------------------------------------
# Client-flow helper (drives the web UI via HTTP)
# ---------------------------------------------------------------------------

def drive_client_login(
    username: str = "alice",
    password: str = "password123",
) -> tuple[requests.Session, requests.Response]:
    """
    Simulate a browser completing the OAuth flow through the client web app.

    Returns (session_with_cookies, final_response) where the session carries
    whatever cookies the client set after the callback.

    Designed to work with both the secure client (port 9000) and the insecure
    client (port 9002) — it reads the redirect_uri from the /login redirect so
    the callback goes to the right place regardless of port.
    """
    sess = requests.Session()

    # 1. GET /login — client redirects us to the auth server
    r1 = sess.get(f"{CLIENT_BASE}/login", allow_redirects=False, timeout=5)
    assert r1.status_code in (301, 302), f"/login returned {r1.status_code}"
    auth_url = r1.headers["Location"]
    parsed   = urllib.parse.urlparse(auth_url)
    qs       = urllib.parse.parse_qs(parsed.query)

    # 2. POST credentials to auth server login form
    r2 = sess.post(
        f"{parsed.scheme}://{parsed.netloc}{parsed.path}",
        data={
            "client_id":      qs.get("client_id",      ["demo-client"])[0],
            "redirect_uri":   qs.get("redirect_uri",   [""])[0],
            "scope":          qs.get("scope",           ["read write profile"])[0],
            "state":          qs.get("state",           [""])[0],
            "code_challenge": qs.get("code_challenge",  [""])[0],
            "username":       username,
            "password":       password,
        },
        allow_redirects=False,
        timeout=5,
    )
    assert r2.status_code in (301, 302), f"Auth POST returned {r2.status_code}"

    # 3. Follow redirect to client /callback — capture raw response for header inspection
    callback_url = r2.headers["Location"]
    r3 = sess.get(callback_url, allow_redirects=False, timeout=5)

    # 4. If callback issues another redirect (to /), follow it
    if r3.status_code in (301, 302):
        sess.get(f"{CLIENT_BASE}/", allow_redirects=False, timeout=5)

    return sess, r3
