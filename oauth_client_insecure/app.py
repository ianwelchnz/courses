"""
*** DELIBERATELY INSECURE OAuth 2.0 Client ***
FOR SECURITY EDUCATION ONLY — DO NOT DEPLOY

Vulnerabilities
---------------
VULN-C1  No state parameter — CSRF unmitigated; attacker can inject an auth
         code into the victim's session
VULN-C2  No PKCE — stolen authorization code is redeemable by anyone
VULN-C3  Tokens stored in plain cookies (httponly=False) — readable by any
         JavaScript on the page via document.cookie
VULN-C4  CLIENT_SECRET printed in a before_request hook — leaks to every log line
VULN-C5  ?next= redirect param in logout is not validated — open redirect;
         attacker sends victim to http://evil.example.com after logout
VULN-C6  No token refresh — 401 from resource server just redirects to login
VULN-C7  error= query param reflected unescaped in callback page — XSS;
         try /callback?error=<script>alert(1)</script>

Insecure auth server:     http://localhost:8001
Insecure resource server: http://localhost:9003
Runs on:                  http://localhost:9002

Note: The insecure auth server only has http://localhost:9000/callback registered,
but it ignores redirect_uri entirely (VULN-6 on the auth server side), so port
9002 works anyway — this demonstrates that vulnerability in action.
"""
import urllib.parse

import requests
from flask import Flask, make_response, redirect, request

app = Flask(__name__)
# [VULN-C3] Predictable hardcoded session key; tokens are in plain cookies anyway.
app.secret_key = "hardcoded-insecure-secret"

AUTH_BASE     = "http://localhost:8001"
RESOURCE_BASE = "http://localhost:9003"
CLIENT_ID     = "demo-client"
CLIENT_SECRET = "demo-secret"
REDIRECT_URI  = "http://localhost:9002/callback"
SCOPES        = "read write profile"


# ---------------------------------------------------------------------------
# [VULN-C4] Secret logged on every single request
# ---------------------------------------------------------------------------

@app.before_request
def log_secret():
    print(f"[DEBUG] client_id={CLIENT_ID} client_secret={CLIENT_SECRET}")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _page(body: str) -> str:
    return (
        "<!doctype html><html><head><title>Insecure OAuth Client</title><style>"
        "body{font-family:sans-serif;margin:0}"
        "nav{background:#600;padding:12px 24px;margin-bottom:24px}"
        "nav a{color:#fff;margin-right:16px;text-decoration:none}"
        ".warn{color:#ff9;font-weight:bold;margin-right:16px}"
        "main{max-width:720px;margin:0 auto;padding:0 24px}"
        "input{display:block;width:100%;padding:8px;margin:6px 0;box-sizing:border-box}"
        "button,input[type=submit]{padding:8px 20px;cursor:pointer}"
        "table{border-collapse:collapse;width:100%}"
        "td,th{border:1px solid #ccc;padding:8px;text-align:left}"
        "th{background:#f0f0f0}"
        ".vuln{background:#fff0f0;border-left:4px solid #c00;padding:8px;margin:8px 0}"
        "code{background:#f4f4f4;padding:2px 6px;border-radius:3px}"
        "</style></head><body>"
        '<nav><span class="warn">⚠ INSECURE CLIENT</span>'
        '<a href="/">Home</a><a href="/items">Items</a>'
        '<a href="/me">Token Info</a><a href="/logout" style="color:#f99">Logout</a></nav>'
        f"<main>{body}</main></body></html>"
    )


def _get_token() -> str | None:
    # [VULN-C3] Token comes from a plain cookie — document.cookie exposes it to JS.
    return request.cookies.get("access_token")


def _call_api(method: str, path: str, **kwargs):
    token = _get_token()
    if not token:
        return None, "not_logged_in"
    resp = requests.request(
        method, RESOURCE_BASE + path,
        headers={"Authorization": f"Bearer {token}"},
        **kwargs,
    )
    # [VULN-C6] No refresh logic — errors surface as-is.
    return resp, None


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/")
def index():
    token = _get_token()
    if token:
        body = (
            "<h2>Logged in (insecure session)</h2>"
            '<div class="vuln"><b>[VULN-C3]</b> Your access token lives in a plain '
            "cookie. Open your browser console and run "
            "<code>document.cookie</code> to see it.</div>"
            '<p><a href="/items">Items</a> &nbsp;|&nbsp; <a href="/me">Token info</a></p>'
        )
    else:
        body = (
            "<h2>Insecure OAuth Demo Client</h2>"
            f"<p>Auth server: <code>{AUTH_BASE}</code> &nbsp;|&nbsp; "
            f"Resource server: <code>{RESOURCE_BASE}</code></p>"
            '<p><a href="/login"><button>Login (no PKCE, no state)</button></a></p>'
        )
    return _page(body)


@app.get("/login")
def login():
    # [VULN-C1] No state parameter — a malicious page can trigger this flow and
    #           inject the resulting code into an unsuspecting user's session.
    # [VULN-C2] No code_challenge — the authorization code can be stolen and
    #           exchanged by an attacker without needing the verifier.
    params = urllib.parse.urlencode({
        "response_type": "code",
        "client_id":     CLIENT_ID,
        "redirect_uri":  REDIRECT_URI,
        "scope":         SCOPES,
        # No state, no code_challenge / code_challenge_method
    })
    return redirect(f"{AUTH_BASE}/authorize?{params}")


@app.get("/callback")
def callback():
    error = request.args.get("error")
    if error:
        # [VULN-C7] Raw query param injected into HTML without escaping.
        # Visit /callback?error=<script>alert(document.cookie)</script> to see XSS.
        return f"<h1>Authorization Error</h1><p>{error}</p>", 400

    code = request.args.get("code")
    # [VULN-C1] No state is checked here — the authorization code accepted
    #           regardless of whether this client initiated the flow.

    r = requests.post(f"{AUTH_BASE}/token", data={
        "grant_type":    "authorization_code",
        "code":          code,
        "redirect_uri":  REDIRECT_URI,
        "client_id":     CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        # [VULN-C2] No code_verifier
    })
    if not r.ok:
        return _page(f"<h2>Token exchange failed</h2><p>{r.json()}</p>")

    data  = r.json()
    resp  = make_response(redirect("/"))
    # [VULN-C3] httponly=False — JavaScript can read these with document.cookie.
    resp.set_cookie("access_token",  data.get("access_token", ""),
                    httponly=False, samesite=None, secure=False)
    resp.set_cookie("refresh_token", data.get("refresh_token", ""),
                    httponly=False, samesite=None, secure=False)
    return resp


@app.get("/items")
def items():
    resp, err = _call_api("GET", "/api/items")
    if err == "not_logged_in":
        return redirect("/login")
    if resp and resp.status_code == 401:
        # [VULN-C6] No refresh — just bounce back to login.
        return redirect("/login")

    rows = ""
    if resp and resp.ok:
        for item in resp.json().get("items", []):
            rows += (f"<tr><td>{item['id']}</td><td>{item['name']}</td>"
                     f"<td>{item['owner']}</td><td>{item['value']}</td></tr>")

    body = (
        "<h2>Items</h2>"
        '<div class="vuln"><b>[VULN-R5 — visible here]</b> The insecure resource '
        "server returns all users' items with no owner filtering.</div>"
        "<table><tr><th>ID</th><th>Name</th><th>Owner</th><th>Value</th></tr>"
        f"{rows}</table>"
        "<h3>Create item</h3>"
        '<form method="POST" action="/items">'
        '<input name="name" placeholder="Item name" required>'
        '<button type="submit">Create</button></form>'
    )
    return _page(body)


@app.post("/items")
def create_item():
    _call_api("POST", "/api/items", json={"name": request.form.get("name", "Unnamed")})
    return redirect("/items")


@app.get("/me")
def me():
    resp, err = _call_api("GET", "/api/me")
    if err == "not_logged_in":
        return redirect("/login")
    data = resp.json() if resp and resp.ok else {}
    rows = "".join(
        f"<tr><th>{k}</th><td><code>{v}</code></td></tr>"
        for k, v in data.items()
    )
    return _page(f"<h2>Token Claims</h2><table>{rows}</table>")


@app.get("/logout")
def logout():
    # [VULN-C5] next= not validated — attacker sends victim to any external URL.
    # e.g. /logout?next=http://evil.example.com
    next_url = request.args.get("next", "/")
    resp = make_response(redirect(next_url))
    resp.delete_cookie("access_token")
    resp.delete_cookie("refresh_token")
    return resp


# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("*** INSECURE OAuth client on http://localhost:9002 — EDUCATION ONLY ***")
    print(f"  Auth server:     {AUTH_BASE}")
    print(f"  Resource server: {RESOURCE_BASE}")
    app.run(port=9002, debug=True)
