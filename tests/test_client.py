"""
Client application tests
========================
Security tests  — FAIL against oauth_client_insecure/, PASS when fixed.
Regression tests — PASS against both; prove the UI flows still work.

The helper `drive_client_login()` simulates a browser driving the full
OAuth flow through the client web app, giving us an authenticated session
with cookies just as a real user would have.
"""
import uuid
import urllib.parse

import pytest
import requests

from conftest import AUTH_BASE, CLIENT_BASE, REDIRECT_URI, drive_client_login


# ===========================================================================
# Security tests
# ===========================================================================

class TestCSRFProtection:

    def test_login_generates_state_parameter(self):
        """[VULN-C1] /login must include a non-empty state in the auth server URL."""
        r = requests.get(f"{CLIENT_BASE}/login", allow_redirects=False)
        assert r.status_code in (301, 302)
        qs = urllib.parse.parse_qs(
            urllib.parse.urlparse(r.headers["Location"]).query
        )
        state = qs.get("state", [""])[0]
        assert state, "/login redirect must include a non-empty state parameter"

    def test_state_is_unique_per_login_attempt(self):
        """[VULN-C1] Each /login call must generate a fresh, unpredictable state."""
        states = set()
        for _ in range(4):
            r = requests.get(f"{CLIENT_BASE}/login", allow_redirects=False)
            qs = urllib.parse.parse_qs(
                urllib.parse.urlparse(r.headers["Location"]).query
            )
            states.add(qs.get("state", [""])[0])
        assert len(states) == 4, (
            "state must be different on every /login call "
            f"(got repeated values: {states})"
        )

    def test_callback_with_wrong_state_rejected(self):
        """[VULN-C1] /callback must reject a state that doesn't match the session."""
        sess = requests.Session()
        # Start flow to plant the real state into the session cookie
        sess.get(f"{CLIENT_BASE}/login", allow_redirects=False)

        # Deliver callback with a mismatched state value
        r = sess.get(f"{CLIENT_BASE}/callback",
                     params={"code": "any-code", "state": "WRONG_STATE_VALUE"},
                     allow_redirects=False)

        # Must respond with 400 or redirect to an error page — not to /
        if r.status_code in (301, 302):
            dest = r.headers.get("Location", "")
            assert dest.rstrip("/") not in ("", "/", CLIENT_BASE, CLIENT_BASE + "/"), (
                "CSRF: callback with wrong state must not redirect to the home page"
            )
        else:
            assert r.status_code == 400, (
                f"CSRF: wrong state must return 400, got {r.status_code}"
            )


class TestPKCEUsage:

    def test_login_includes_pkce_challenge(self):
        """[VULN-C2] /login must include code_challenge in the auth URL."""
        r = requests.get(f"{CLIENT_BASE}/login", allow_redirects=False)
        qs = urllib.parse.parse_qs(
            urllib.parse.urlparse(r.headers["Location"]).query
        )
        assert qs.get("code_challenge", [""])[0], (
            "/login must include a PKCE code_challenge"
        )
        assert qs.get("code_challenge_method", [""])[0] == "S256", (
            "PKCE method must be S256"
        )

    def test_pkce_challenge_differs_per_login(self):
        """[VULN-C2] Each /login must generate a fresh PKCE verifier/challenge pair."""
        challenges = set()
        for _ in range(3):
            r = requests.get(f"{CLIENT_BASE}/login", allow_redirects=False)
            qs = urllib.parse.parse_qs(
                urllib.parse.urlparse(r.headers["Location"]).query
            )
            challenges.add(qs.get("code_challenge", [""])[0])
        assert len(challenges) == 3, (
            "code_challenge must be different on every /login call"
        )


class TestCookieSecurity:

    def test_tokens_stored_as_httponly_cookies(self):
        """[VULN-C3] access_token and refresh_token cookies must carry the HttpOnly flag."""
        sess, callback_resp = drive_client_login()

        # Inspect the raw Set-Cookie headers from the callback response,
        # which is where the tokens are first written.
        raw_set_cookie = callback_resp.raw.headers.getlist("Set-Cookie")

        # Fall back to checking the session cookie jar if raw headers are empty
        # (can happen when the callback immediately redirects).
        if not raw_set_cookie:
            for cookie in sess.cookies:
                if "token" in cookie.name.lower():
                    has_httponly = (cookie._rest or {}).get("HttpOnly") is not None
                    assert has_httponly, (
                        f"Cookie '{cookie.name}' must have the HttpOnly flag set"
                    )
            return

        for hdr in raw_set_cookie:
            lower = hdr.lower()
            if "token" in lower.split(";")[0]:
                assert "httponly" in lower, (
                    f"Cookie missing HttpOnly flag: {hdr}"
                )


class TestOpenRedirect:

    def test_logout_does_not_follow_external_next_param(self):
        """[VULN-C5] /logout must not redirect to an arbitrary external URL."""
        evil = "http://evil.example.com/phishing"

        # Try both GET and POST since the fixed client uses POST
        for method in (requests.get, requests.post):
            r = method(f"{CLIENT_BASE}/logout",
                       params={"next": evil},
                       allow_redirects=False)
            location = r.headers.get("Location", "")
            assert "evil.example.com" not in location, (
                f"/logout must not redirect to external URL, got Location: {location}"
            )


class TestXSS:

    def test_callback_error_param_is_html_escaped(self):
        """[VULN-C7] The 'error' query param must be HTML-escaped in the error page."""
        payload = "<script>alert(document.cookie)</script>"
        r = requests.get(f"{CLIENT_BASE}/callback",
                         params={"error": payload},
                         allow_redirects=False)
        body = r.text
        assert "<script>" not in body, (
            "Raw <script> tag found in callback error page — XSS vulnerability present"
        )
        # Either the tag is escaped OR the error is not reflected at all
        assert "&lt;script&gt;" in body or "script" not in body, (
            "HTML must be escaped, not rendered"
        )


# ===========================================================================
# Regression tests
# ===========================================================================

class TestLoginFlow:

    def test_login_redirects_to_auth_server(self):
        """GET /login must redirect to the configured auth server's /authorize."""
        r = requests.get(f"{CLIENT_BASE}/login", allow_redirects=False)
        assert r.status_code in (301, 302)
        location = r.headers.get("Location", "")
        assert "/authorize" in location, (
            f"/login must redirect to /authorize, got: {location}"
        )

    def test_unauthenticated_items_page_redirects_to_login(self):
        """GET /items without a session must redirect to /login."""
        r = requests.get(f"{CLIENT_BASE}/items", allow_redirects=False)
        assert r.status_code in (301, 302)
        assert "/login" in r.headers.get("Location", ""), (
            "Unauthenticated /items must redirect to /login"
        )

    def test_full_flow_results_in_authenticated_session(self):
        """Completing the OAuth flow must result in an authenticated session."""
        sess, _ = drive_client_login()
        r = sess.get(f"{CLIENT_BASE}/items", allow_redirects=True)
        assert r.status_code == 200
        assert "/login" not in r.url, (
            "After login, /items must serve content, not redirect to /login"
        )


class TestItemManagementViaClient:

    def test_create_item_appears_on_items_page(self):
        """Creating an item via the client must make it visible on the items page."""
        sess, _ = drive_client_login()
        unique = "client-create-" + uuid.uuid4().hex

        r = sess.post(f"{CLIENT_BASE}/items",
                      data={"name": unique},
                      allow_redirects=True)
        assert r.status_code == 200
        assert unique in r.text, (
            f"Created item '{unique}' must appear on the items page"
        )

    def test_items_page_shows_only_current_users_items(self):
        """Each user's items page must show only their own items."""
        alice_sess, _ = drive_client_login("alice", "password123")
        bob_sess,   _ = drive_client_login("bob",   "password456")

        alice_item = "alice-client-" + uuid.uuid4().hex
        bob_item   = "bob-client-"   + uuid.uuid4().hex

        alice_sess.post(f"{CLIENT_BASE}/items",
                        data={"name": alice_item}, allow_redirects=True)
        bob_sess.post(f"{CLIENT_BASE}/items",
                      data={"name": bob_item},   allow_redirects=True)

        alice_page = alice_sess.get(f"{CLIENT_BASE}/items").text
        bob_page   = bob_sess.get(f"{CLIENT_BASE}/items").text

        assert alice_item in  alice_page, "Alice must see her own item"
        assert bob_item   not in alice_page, "Alice must not see Bob's item"
        assert bob_item   in  bob_page,   "Bob must see his own item"
        assert alice_item not in bob_page,   "Bob must not see Alice's item"

    def test_different_items_created_have_different_names(self):
        """Each item creation must persist the exact name given (anti-hardcoding)."""
        sess, _ = drive_client_login()
        names = ["widget-" + uuid.uuid4().hex for _ in range(3)]
        for name in names:
            sess.post(f"{CLIENT_BASE}/items", data={"name": name},
                      allow_redirects=True)
        page = sess.get(f"{CLIENT_BASE}/items").text
        for name in names:
            assert name in page, f"Item '{name}' must appear on the page after creation"


class TestLogoutRegression:

    def test_logout_clears_session(self):
        """After logout, /items must redirect to /login again."""
        sess, _ = drive_client_login()

        # Confirm items page is accessible
        r1 = sess.get(f"{CLIENT_BASE}/items", allow_redirects=False)
        assert r1.status_code not in (301, 302) or "/login" not in r1.headers.get("Location", "")

        # Logout (try both GET and POST)
        sess.post(f"{CLIENT_BASE}/logout", allow_redirects=False)
        sess.get(f"{CLIENT_BASE}/logout",  allow_redirects=False)

        # Items page must now require login again
        r2 = sess.get(f"{CLIENT_BASE}/items", allow_redirects=False)
        assert r2.status_code in (301, 302), (
            "After logout, /items must redirect (to /login)"
        )
        assert "/login" in r2.headers.get("Location", ""), (
            "Post-logout /items must redirect to /login"
        )
