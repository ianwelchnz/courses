"""
OAuth 2.0 Client Application
=============================
Full Authorization Code + PKCE flow against the secure auth server.
Stores tokens in a server-side Flask session (signed cookie).
Automatically refreshes access tokens before they expire.

Routes
------
GET  /                      — home (login status)
GET  /login                 — start OAuth flow
GET  /callback              — handle redirect from auth server
GET  /items                 — list / manage items (calls resource server)
POST /items                 — create item
POST /items/<id>/delete     — delete item (HTML forms can't send DELETE)
GET  /me                    — show token claims from resource server
POST /logout                — revoke refresh token, clear session

Auth server:     http://localhost:8000  (client: demo-client / demo-secret)
Resource server: http://localhost:9001
Runs on:         http://localhost:9000
"""
import base64
import hashlib
import html
import secrets
import time
import urllib.parse

import jwt as _jwt
import requests
from flask import Flask, redirect, request, session, url_for

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)  # ephemeral; sessions reset on server restart

AUTH_BASE     = "http://localhost:8000"
RESOURCE_BASE = "http://localhost:9001"
CLIENT_ID     = "demo-client"
CLIENT_SECRET = "demo-secret"
REDIRECT_URI  = "http://localhost:9000/callback"
SCOPES        = "read write profile"


# ---------------------------------------------------------------------------
# PKCE helpers (S256 — must match oauth_server/server.py::_s256)
# ---------------------------------------------------------------------------

def _pkce_verifier() -> str:
    return secrets.token_urlsafe(32)


def _pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


# ---------------------------------------------------------------------------
# Token management
# ---------------------------------------------------------------------------

def _logged_in() -> bool:
    return bool(session.get("access_token"))


def _refresh_tokens() -> str | None:
    """Exchange stored refresh token for new tokens. Returns error string or None."""
    rt = session.get("refresh_token")
    if not rt:
        return "no_refresh_token"
    r = requests.post(f"{AUTH_BASE}/token", data={
        "grant_type":    "refresh_token",
        "refresh_token": rt,
        "client_id":     CLIENT_ID,
        "client_secret": CLIENT_SECRET,
    })
    if not r.ok:
        session.clear()
        return r.json().get("error", "refresh_failed")
    data = r.json()
    session["access_token"]  = data["access_token"]
    session["refresh_token"] = data["refresh_token"]
    session["token_expiry"]  = time.time() + int(data["expires_in"])
    return None


def _call_api(method: str, path: str, **kwargs):
    """Call resource server with auto-refresh. Returns (response, error_str | None)."""
    if not _logged_in():
        return None, "not_logged_in"

    # Proactively refresh if the token expires within 30 s.
    if session.get("token_expiry", 0) - time.time() < 30:
        err = _refresh_tokens()
        if err:
            return None, err

    def _req():
        return requests.request(
            method, RESOURCE_BASE + path,
            headers={"Authorization": f"Bearer {session['access_token']}"},
            **kwargs,
        )

    resp = _req()
    if resp.status_code == 401:        # Token may have expired between the check and the request — retry once.
        err = _refresh_tokens()
        if err:
            return None, err
        resp = _req()
    return resp, None


# ---------------------------------------------------------------------------
# HTML rendering
# ---------------------------------------------------------------------------

def _page(body: str) -> str:
    logout_btn = (
        '<form method="POST" action="/logout" style="display:inline">'
        '<button style="background:none;border:none;color:#f66;'
        'cursor:pointer;font-size:1em;padding:0">Logout</button></form>'
        if _logged_in()
        else '<a href="/login" style="color:#6f6">Login</a>'
    )
    return (
        "<!doctype html><html><head><title>OAuth Client</title><style>"
        "body{font-family:sans-serif;margin:0}"
        "nav{background:#333;padding:12px 24px;margin-bottom:24px}"
        "nav a{color:#fff;margin-right:16px;text-decoration:none}"
        "main{max-width:720px;margin:0 auto;padding:0 24px}"
        "input{display:block;width:100%;padding:8px;margin:6px 0;box-sizing:border-box}"
        "button,input[type=submit]{padding:8px 20px;cursor:pointer}"
        "table{border-collapse:collapse;width:100%}"
        "td,th{border:1px solid #ccc;padding:8px;text-align:left}"
        "th{background:#f0f0f0}"
        "code{background:#f4f4f4;padding:2px 6px;border-radius:3px}"
        "</style></head><body>"
        f'<nav><a href="/">Home</a><a href="/items">Items</a>'
        f'<a href="/me">Token Info</a>{logout_btn}</nav>'
        f"<main>{body}</main></body></html>"
    )


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/")
def index():
    if _logged_in():
        try:
            claims   = _jwt.decode(session["access_token"],
                                   options={"verify_signature": False},
                                   algorithms=["RS256"])
            user      = claims.get("sub", "unknown")
            remaining = max(0, int(claims.get("exp", 0) - time.time()))
            body = (f"<h2>Welcome, {user}</h2>"
                    f"<p>Access token expires in <b>{remaining}s</b>. "
                    "It will be refreshed automatically.</p>"
                    '<p><a href="/items">View your items</a> &nbsp;|&nbsp; '
                    '<a href="/me">Token info</a></p>')
        except Exception:
            body = "<h2>Logged in</h2><p><a href='/items'>Items</a></p>"
    else:
        body = (
            "<h2>OAuth 2.0 Demo Client</h2>"
            "<p>Demonstrates Authorization Code + PKCE, automatic token refresh, "
            "and scope-protected resource access.</p>"
            f"<p>Auth server: <code>{AUTH_BASE}</code> &nbsp;|&nbsp; "
            f"Resource server: <code>{RESOURCE_BASE}</code></p>"
            '<p><a href="/login"><button>Login with OAuth</button></a></p>'
        )
    return _page(body)


@app.get("/login")
def login():
    verifier  = _pkce_verifier()
    challenge = _pkce_challenge(verifier)
    state     = secrets.token_urlsafe(16)

    session["pkce_verifier"] = verifier
    session["oauth_state"]   = state

    params = urllib.parse.urlencode({
        "response_type":         "code",
        "client_id":             CLIENT_ID,
        "redirect_uri":          REDIRECT_URI,
        "scope":                 SCOPES,
        "state":                 state,
        "code_challenge":        challenge,
        "code_challenge_method": "S256",
    })
    return redirect(f"{AUTH_BASE}/authorize?{params}")


@app.get("/callback")
def callback():
    error = request.args.get("error")
    if error:
        desc = request.args.get("error_description", "")
        return _page(f"<h2>Authorization error</h2>"
                     f"<p><b>{html.escape(error)}</b>: {html.escape(desc)}</p>"
                     '<p><a href="/login">Try again</a></p>')

    # CSRF guard — state must match what we stored before the redirect.
    if request.args.get("state") != session.pop("oauth_state", None):
        return _page("<h2>Error</h2><p>State mismatch — possible CSRF.</p>"), 400

    r = requests.post(f"{AUTH_BASE}/token", data={
        "grant_type":    "authorization_code",
        "code":          request.args.get("code"),
        "redirect_uri":  REDIRECT_URI,
        "client_id":     CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "code_verifier": session.pop("pkce_verifier", ""),
    })
    if not r.ok:
        return _page(f"<h2>Token exchange failed</h2><p>{r.json().get('error')}</p>")

    data = r.json()
    session["access_token"]  = data["access_token"]
    session["refresh_token"] = data["refresh_token"]
    session["token_expiry"]  = time.time() + int(data["expires_in"])
    return redirect(url_for("index"))


@app.get("/items")
def items():
    if not _logged_in():
        return redirect(url_for("login"))

    resp, err = _call_api("GET", "/api/items")
    if err:
        return redirect(url_for("login"))

    rows = ""
    if resp and resp.ok:
        for item in resp.json().get("items", []):
            rows += (
                f"<tr><td>{item['id']}</td><td>{item['name']}</td>"
                f"<td>{item['value']}</td><td>"
                f'<form method="POST" action="/items/{item["id"]}/delete" style="display:inline">'
                '<button onclick="return confirm(\'Delete?\')">Delete</button></form>'
                "</td></tr>"
            )
    elif resp:
        rows = f"<tr><td colspan=4>{resp.json()}</td></tr>"

    body = (
        "<h2>Your Items</h2>"
        "<table><tr><th>ID</th><th>Name</th><th>Value</th><th></th></tr>"
        f"{rows}</table>"
        "<h3>Add item</h3>"
        '<form method="POST" action="/items">'
        '<input name="name" placeholder="Item name" required>'
        '<button type="submit">Create</button></form>'
    )
    return _page(body)


@app.post("/items")
def create_item():
    if not _logged_in():
        return redirect(url_for("login"))
    _call_api("POST", "/api/items", json={"name": request.form.get("name", "Unnamed")})
    return redirect(url_for("items"))


@app.post("/items/<int:item_id>/delete")
def delete_item(item_id):
    if not _logged_in():
        return redirect(url_for("login"))
    _call_api("DELETE", f"/api/items/{item_id}")
    return redirect(url_for("items"))


@app.get("/me")
def me():
    if not _logged_in():
        return redirect(url_for("login"))
    resp, err = _call_api("GET", "/api/me")
    if err or not resp or not resp.ok:
        return _page("<h2>Error</h2><p>Could not fetch token info.</p>")
    rows = "".join(
        f"<tr><th>{k}</th><td><code>{v}</code></td></tr>"
        for k, v in resp.json().items()
    )
    return _page(f"<h2>Token Claims</h2><table>{rows}</table>")


@app.post("/logout")
def logout():
    rt = session.get("refresh_token")
    if rt:
        requests.post(f"{AUTH_BASE}/revoke", data={
            "token":         rt,
            "client_id":     CLIENT_ID,
            "client_secret": CLIENT_SECRET,
        })
    session.clear()
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print(f"Secure OAuth client on http://localhost:9000")
    print(f"  Auth server:     {AUTH_BASE}")
    print(f"  Resource server: {RESOURCE_BASE}")
    app.run(port=9000, debug=True)
