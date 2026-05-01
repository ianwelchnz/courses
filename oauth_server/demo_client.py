"""
Demo client — exercises every OAuth flow against the local server.
Run the server first:  python server.py
Then run this script:  python demo_client.py
"""
import base64
import hashlib
import secrets
import sys
import urllib.parse

import requests

BASE = "http://localhost:8000"
REDIRECT = "http://localhost:9000/callback"


def sep(title: str) -> None:
    print(f"\n{'='*60}\n {title}\n{'='*60}")


def check(resp: requests.Response) -> dict:
    if not resp.ok:
        print(f"  ERROR {resp.status_code}: {resp.text}")
        sys.exit(1)
    data = resp.json()
    for k, v in data.items():
        print(f"  {k}: {v}")
    return data


# ---------------------------------------------------------------------------
# 1. Authorization Code flow (confidential client, no PKCE)
# ---------------------------------------------------------------------------
sep("1. Authorization Code — demo-client (confidential)")

params = {
    "response_type": "code",
    "client_id":     "demo-client",
    "redirect_uri":  REDIRECT,
    "scope":         "read profile",
    "state":         "xyz",
}
r = requests.get(f"{BASE}/authorize", params=params, allow_redirects=False)
print(f"  GET /authorize → {r.status_code}")

# Simulate the user filling in the login form
form = {
    "client_id":    "demo-client",
    "redirect_uri": REDIRECT,
    "scope":        "read profile",
    "state":        "xyz",
    "code_challenge": "",
    "username":     "alice",
    "password":     "password123",
}
r = requests.post(f"{BASE}/authorize", data=form, allow_redirects=False)
location = r.headers["Location"]
print(f"  POST /authorize → redirect to: {location}")

parsed = urllib.parse.urlparse(location)
qs     = urllib.parse.parse_qs(parsed.query)
code   = qs["code"][0]
print(f"  Auth code: {code}")

r = requests.post(f"{BASE}/token", data={
    "grant_type":   "authorization_code",
    "code":         code,
    "redirect_uri": REDIRECT,
    "client_id":    "demo-client",
    "client_secret": "demo-secret",
})
tokens = check(r)
access_token  = tokens["access_token"]
refresh_token = tokens["refresh_token"]


# ---------------------------------------------------------------------------
# 2. Userinfo (protected resource)
# ---------------------------------------------------------------------------
sep("2. /userinfo with access token")
r = requests.get(f"{BASE}/userinfo", headers={"Authorization": f"Bearer {access_token}"})
check(r)


# ---------------------------------------------------------------------------
# 3. Token introspection
# ---------------------------------------------------------------------------
sep("3. Introspect access token")
r = requests.post(f"{BASE}/introspect", data={
    "token":            access_token,
    "token_type_hint":  "access_token",
    "client_id":        "demo-client",
    "client_secret":    "demo-secret",
})
check(r)

sep("3b. Introspect refresh token")
r = requests.post(f"{BASE}/introspect", data={
    "token":            refresh_token,
    "token_type_hint":  "refresh_token",
    "client_id":        "demo-client",
    "client_secret":    "demo-secret",
})
check(r)


# ---------------------------------------------------------------------------
# 4. Refresh token grant (with rotation)
# ---------------------------------------------------------------------------
sep("4. Refresh token grant — token rotation")
r = requests.post(f"{BASE}/token", data={
    "grant_type":    "refresh_token",
    "refresh_token": refresh_token,
    "client_id":     "demo-client",
    "client_secret": "demo-secret",
})
new_tokens    = check(r)
new_access    = new_tokens["access_token"]
new_refresh   = new_tokens["refresh_token"]

print(f"\n  Old refresh token still works? ", end="")
r2 = requests.post(f"{BASE}/token", data={
    "grant_type":    "refresh_token",
    "refresh_token": refresh_token,       # the OLD one
    "client_id":     "demo-client",
    "client_secret": "demo-secret",
})
print("YES (bug!)" if r2.ok else f"NO — {r2.json()['error']} ✓  (rotation working)")


# ---------------------------------------------------------------------------
# 5. Scope downgrade via refresh
# ---------------------------------------------------------------------------
sep("5. Scope downgrade via refresh (read only, drop profile)")
r = requests.post(f"{BASE}/token", data={
    "grant_type":    "refresh_token",
    "refresh_token": new_refresh,
    "scope":         "read",
    "client_id":     "demo-client",
    "client_secret": "demo-secret",
})
narrowed = check(r)
narrowed_refresh = narrowed["refresh_token"]


# ---------------------------------------------------------------------------
# 6. Revocation
# ---------------------------------------------------------------------------
sep("6. Revoke refresh token")
r = requests.post(f"{BASE}/revoke", data={
    "token":            narrowed_refresh,
    "token_type_hint":  "refresh_token",
    "client_id":        "demo-client",
    "client_secret":    "demo-secret",
})
print(f"  POST /revoke → {r.status_code} (200 = success)")

r = requests.post(f"{BASE}/token", data={
    "grant_type":    "refresh_token",
    "refresh_token": narrowed_refresh,
    "client_id":     "demo-client",
    "client_secret": "demo-secret",
})
print(f"  Using revoked token → {r.json()['error']} ✓")


# ---------------------------------------------------------------------------
# 7. PKCE flow (public client)
# ---------------------------------------------------------------------------
sep("7. Authorization Code + PKCE — pkce-client (public)")

verifier  = secrets.token_urlsafe(32)
challenge = base64.urlsafe_b64encode(
    hashlib.sha256(verifier.encode()).digest()
).rstrip(b"=").decode()

form = {
    "client_id":     "pkce-client",
    "redirect_uri":  REDIRECT,
    "scope":         "read profile",
    "state":         "abc",
    "code_challenge": challenge,
    "username":      "bob",
    "password":      "password456",
}
r = requests.post(f"{BASE}/authorize", data=form, allow_redirects=False)
loc   = r.headers["Location"]
code  = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)["code"][0]
print(f"  Auth code: {code}")

r = requests.post(f"{BASE}/token", data={
    "grant_type":    "authorization_code",
    "code":          code,
    "redirect_uri":  REDIRECT,
    "client_id":     "pkce-client",
    "code_verifier": verifier,
})
pkce_tokens = check(r)

print("\n  Wrong verifier rejected? ", end="")
# Re-run the authorize flow to get a new code with the same challenge
r = requests.post(f"{BASE}/authorize", data=form, allow_redirects=False)
code2 = urllib.parse.parse_qs(urllib.parse.urlparse(r.headers["Location"]).query)["code"][0]
r2 = requests.post(f"{BASE}/token", data={
    "grant_type":    "authorization_code",
    "code":          code2,
    "redirect_uri":  REDIRECT,
    "client_id":     "pkce-client",
    "code_verifier": "wrong-verifier",
})
print("YES (bug!)" if r2.ok else f"NO — {r2.json()['error']} ✓")


# ---------------------------------------------------------------------------
# 8. Client Credentials
# ---------------------------------------------------------------------------
sep("8. Client credentials grant")
r = requests.post(f"{BASE}/token", data={
    "grant_type":    "client_credentials",
    "client_id":     "demo-client",
    "client_secret": "demo-secret",
    "scope":         "read",
})
check(r)


# ---------------------------------------------------------------------------
# 9. JWKS endpoint
# ---------------------------------------------------------------------------
sep("9. JWKS (public key set for RS256)")
r = requests.get(f"{BASE}/jwks")
jwks = r.json()
key = jwks["keys"][0]
print(f"  kty={key['kty']}  alg={key['alg']}  use={key['use']}")
print(f"  n (first 40 chars): {key['n'][:40]}...")


print("\n\nAll flows completed successfully.\n")
