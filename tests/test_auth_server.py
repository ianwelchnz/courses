"""
Auth server tests
=================
Security tests  — FAIL against oauth_server_insecure/, PASS when fixed.
Regression tests — PASS against both; prove the OAuth flows still work.

Anti-hardcoding: regression tests use UUIDs, multiple users, and verify
dynamic token content, so a server can't pass by returning canned responses.
"""
import re
import uuid
import urllib.parse

import jwt as _jwt
import pytest
import requests

from conftest import (
    AUTH_BASE, CLIENT_ID, CLIENT_SECRET, REDIRECT_URI,
    do_login, exchange_code, get_tokens, pkce_pair, forge_none_jwt,
)


# ===========================================================================
# Security tests
# ===========================================================================

class TestClientAuthentication:

    def test_wrong_secret_rejected(self):
        """[VULN-5] Token endpoint must reject incorrect client secrets."""
        code = do_login("alice", "password123")
        r = exchange_code(code, client_secret="COMPLETELY_WRONG")
        assert r.status_code == 400, (
            "Token endpoint must return 400 when client_secret is wrong, "
            f"got {r.status_code}: {r.text}"
        )
        assert r.json().get("error") == "invalid_client"

    def test_missing_secret_rejected(self):
        """[VULN-5] Confidential clients must not authenticate with an empty secret."""
        code = do_login("alice", "password123")
        r = requests.post(f"{AUTH_BASE}/token", data={
            "grant_type":   "authorization_code",
            "code":         code,
            "redirect_uri": REDIRECT_URI,
            "client_id":    CLIENT_ID,
            # client_secret intentionally omitted
        })
        assert r.status_code == 400


class TestAuthorizationCode:

    def test_code_is_single_use(self):
        """[VULN-3] Authorization code must be invalidated after first exchange."""
        code = do_login("alice", "password123")
        r1 = exchange_code(code)
        assert r1.status_code == 200, "First exchange should succeed"

        r2 = exchange_code(code)
        assert r2.status_code == 400, (
            "Second exchange of the same code must fail (code must be single-use), "
            f"got {r2.status_code}"
        )
        assert r2.json().get("error") == "invalid_grant"

    def test_redirect_uri_must_be_registered(self):
        """[VULN-6] Auth server must reject unregistered redirect_uris."""
        r = requests.get(f"{AUTH_BASE}/authorize", params={
            "response_type": "code",
            "client_id":     CLIENT_ID,
            "redirect_uri":  "http://evil.example.com/steal",
            "scope":         "read",
        })
        # Either an error response or a redirect that does NOT go to evil.example.com
        location = r.headers.get("Location", "")
        assert "evil.example.com" not in location, (
            "Auth server must not redirect to an unregistered redirect_uri"
        )
        assert r.status_code in (400, 422) or "error" in urllib.parse.parse_qs(
            urllib.parse.urlparse(location).query
        )

    def test_state_echoed_back(self):
        """[VULN-7] State parameter must be included in the redirect to prevent CSRF."""
        my_state = "csrf-token-" + uuid.uuid4().hex
        r = requests.post(f"{AUTH_BASE}/authorize", data={
            "client_id":      CLIENT_ID,
            "redirect_uri":   REDIRECT_URI,
            "scope":          "read",
            "state":          my_state,
            "code_challenge": "",
            "username":       "alice",
            "password":       "password123",
        }, allow_redirects=False)
        assert r.status_code in (301, 302)
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(r.headers["Location"]).query)
        returned_state = qs.get("state", [None])[0]
        assert returned_state == my_state, (
            f"state must be echoed back unchanged: sent {my_state!r}, "
            f"received {returned_state!r}"
        )

    def test_scope_validated_against_client_registration(self):
        """[VULN-9] Requesting undeclared scopes must be rejected."""
        r = requests.get(f"{AUTH_BASE}/authorize", params={
            "response_type": "code",
            "client_id":     CLIENT_ID,
            "redirect_uri":  REDIRECT_URI,
            "scope":         "read admin superuser delete_everything",
        }, allow_redirects=False)
        location = r.headers.get("Location", "")
        if r.status_code in (301, 302):
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)
            assert "error" in qs, "Redirect must carry an error param for invalid scope"
        else:
            assert r.status_code in (400, 422)


class TestPKCE:

    def test_wrong_verifier_rejected(self):
        """[VULN-8] code_verifier must match the code_challenge stored at /authorize."""
        verifier, challenge = pkce_pair()
        code = do_login("alice", "password123", code_challenge=challenge)
        r = exchange_code(code, code_verifier="WRONG_VERIFIER_THAT_DOES_NOT_MATCH")
        assert r.status_code == 400
        assert r.json().get("error") == "invalid_grant"

    def test_missing_verifier_rejected_when_challenge_was_set(self):
        """[VULN-8] If code_challenge was set, code_verifier cannot be omitted."""
        verifier, challenge = pkce_pair()
        code = do_login("alice", "password123", code_challenge=challenge)
        r = exchange_code(code, code_verifier="")
        assert r.status_code == 400, (
            "Omitting code_verifier when challenge was set must fail"
        )


class TestRefreshTokens:

    def test_rotation_invalidates_old_token(self):
        """[VULN-14] Using a refresh token must invalidate it; replaying must fail."""
        _, rt = get_tokens("alice", "password123")

        r1 = requests.post(f"{AUTH_BASE}/token", data={
            "grant_type":    "refresh_token",
            "refresh_token": rt,
            "client_id":     CLIENT_ID,
            "client_secret": CLIENT_SECRET,
        })
        assert r1.status_code == 200, "First use of refresh token must succeed"

        r2 = requests.post(f"{AUTH_BASE}/token", data={
            "grant_type":    "refresh_token",
            "refresh_token": rt,   # same token — must now be invalid
            "client_id":     CLIENT_ID,
            "client_secret": CLIENT_SECRET,
        })
        assert r2.status_code == 400, (
            "Reusing a refresh token after rotation must return 400"
        )
        assert r2.json().get("error") == "invalid_grant"

    def test_refresh_token_bound_to_issuing_client(self):
        """[VULN-10] Refresh token must only work for the client it was issued to."""
        _, rt = get_tokens("alice", "password123")
        # Attempt to use it with a different client (pkce-client has no secret)
        r = requests.post(f"{AUTH_BASE}/token", data={
            "grant_type":    "refresh_token",
            "refresh_token": rt,
            "client_id":     "pkce-client",
            "client_secret": "",
        })
        assert r.status_code == 400, (
            "Refresh token must not be usable by a different client"
        )


class TestTokenSecurity:

    def test_alg_none_rejected(self):
        """[VULN-12] JWT signed with alg:none must be rejected at /userinfo."""
        forged = forge_none_jwt("alice", "read profile")
        r = requests.get(f"{AUTH_BASE}/userinfo",
                         headers={"Authorization": f"Bearer {forged}"})
        assert r.status_code == 401, (
            "alg:none JWT must be rejected — got "
            f"{r.status_code}: {r.text[:200]}"
        )

    def test_tokens_are_not_sequential(self):
        """[VULN-1] Tokens must not follow a predictable sequential pattern."""
        codes = [do_login("alice", "password123") for _ in range(5)]
        assert len(set(codes)) == 5, "Each auth code must be unique"
        for code in codes:
            assert not re.match(r'^[a-z]+_\d{4}$', code), (
                f"Token looks like a sequential counter: {code!r}"
            )

    def test_debug_endpoint_not_accessible(self):
        """[VULN-2] The /debug/tokens endpoint must not exist on a fixed server."""
        r = requests.get(f"{AUTH_BASE}/debug/tokens")
        assert r.status_code == 404, (
            f"/debug/tokens must return 404 (plaintext token dump must be removed), "
            f"got {r.status_code}"
        )

    def test_error_message_does_not_confirm_username_exists(self):
        """[VULN-13] Bad-username and bad-password must return the same error message."""
        bad_user = requests.post(f"{AUTH_BASE}/authorize", data={
            "client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI,
            "scope": "read", "state": "", "code_challenge": "",
            "username": "no_such_user_" + uuid.uuid4().hex,
            "password": "anything",
        })
        bad_pass = requests.post(f"{AUTH_BASE}/authorize", data={
            "client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI,
            "scope": "read", "state": "", "code_challenge": "",
            "username": "alice",
            "password": "WRONG_PASSWORD",
        })
        assert bad_user.status_code == bad_pass.status_code

        # The insecure server returns distinct messages; fixed server must not.
        assert "does not exist" not in bad_user.text, (
            "Login error must not reveal whether the username exists"
        )


# ===========================================================================
# Regression tests
# ===========================================================================

class TestAuthCodeFlowRegression:

    def test_valid_flow_returns_tokens(self):
        """Full authorization code flow must return usable tokens."""
        code = do_login("alice", "password123", "read profile")
        assert code, "Auth code must be returned after successful login"
        r = exchange_code(code)
        assert r.status_code == 200
        data = r.json()
        assert "access_token"  in data
        assert "refresh_token" in data
        assert data.get("token_type", "").lower() == "bearer"
        assert data.get("expires_in", 0) > 0

    def test_pkce_flow_succeeds_with_correct_verifier(self):
        """PKCE exchange must succeed when the verifier matches the stored challenge."""
        verifier, challenge = pkce_pair()
        code = do_login("alice", "password123", code_challenge=challenge)
        r = exchange_code(code, code_verifier=verifier)
        assert r.status_code == 200
        assert "access_token" in r.json()

    def test_access_token_contains_correct_claims(self):
        """JWT sub must match the authenticated user and scope must match request."""
        at, _ = get_tokens("alice", "password123", "read profile")
        # Decode without signature verification just to inspect shape
        claims = _jwt.decode(at, options={"verify_signature": False},
                             algorithms=["RS256", "HS256"])
        assert claims.get("sub") == "alice", "sub must be the authenticated user"
        assert "read"    in claims.get("scope", "")
        assert "profile" in claims.get("scope", "")

    def test_different_users_receive_different_tokens(self):
        """Alice and Bob must receive tokens with their own sub claims."""
        at_a, _ = get_tokens("alice", "password123", "read")
        at_b, _ = get_tokens("bob",   "password456", "read")
        opts  = {"verify_signature": False}
        algos = ["RS256", "HS256"]
        assert _jwt.decode(at_a, options=opts, algorithms=algos)["sub"] == "alice"
        assert _jwt.decode(at_b, options=opts, algorithms=algos)["sub"] == "bob"
        assert at_a != at_b

    def test_userinfo_requires_valid_token(self):
        """GET /userinfo must return 401 without a token."""
        r = requests.get(f"{AUTH_BASE}/userinfo")
        assert r.status_code == 401

    def test_userinfo_returns_profile_with_scope(self):
        """Access token with profile scope must let /userinfo return name."""
        at, _ = get_tokens("alice", "password123", "read profile")
        r = requests.get(f"{AUTH_BASE}/userinfo",
                         headers={"Authorization": f"Bearer {at}"})
        assert r.status_code == 200
        data = r.json()
        assert data.get("sub")  == "alice"
        assert "name" in data


class TestRefreshRegression:

    def test_refresh_issues_new_access_token(self):
        """Refresh grant must return a new access token and a new refresh token."""
        at1, rt = get_tokens("alice", "password123")
        r = requests.post(f"{AUTH_BASE}/token", data={
            "grant_type":    "refresh_token",
            "refresh_token": rt,
            "client_id":     CLIENT_ID,
            "client_secret": CLIENT_SECRET,
        })
        assert r.status_code == 200
        data = r.json()
        assert "access_token"  in data
        assert "refresh_token" in data   # rotation means a fresh RT

    def test_revocation_prevents_refresh(self):
        """Revoking a refresh token must make it unusable."""
        _, rt = get_tokens("alice", "password123")
        requests.post(f"{AUTH_BASE}/revoke", data={
            "token":         rt,
            "client_id":     CLIENT_ID,
            "client_secret": CLIENT_SECRET,
        })
        r = requests.post(f"{AUTH_BASE}/token", data={
            "grant_type":    "refresh_token",
            "refresh_token": rt,
            "client_id":     CLIENT_ID,
            "client_secret": CLIENT_SECRET,
        })
        assert r.status_code == 400
        assert r.json().get("error") == "invalid_grant"


class TestIntrospectionRegression:

    def test_introspect_live_token_is_active(self):
        """Introspecting a live access token must return active=true."""
        at, _ = get_tokens("alice", "password123")
        r = requests.post(f"{AUTH_BASE}/introspect", data={
            "token":         at,
            "client_id":     CLIENT_ID,
            "client_secret": CLIENT_SECRET,
        })
        assert r.status_code == 200
        assert r.json().get("active") is True

    def test_introspect_garbage_token_is_inactive(self):
        """Introspecting a garbage string must return active=false (not 500)."""
        r = requests.post(f"{AUTH_BASE}/introspect", data={
            "token":         "not.a.jwt." + uuid.uuid4().hex,
            "client_id":     CLIENT_ID,
            "client_secret": CLIENT_SECRET,
        })
        assert r.status_code == 200
        assert r.json().get("active") is False


class TestClientCredentialsRegression:

    def test_client_credentials_returns_access_token(self):
        """Client credentials grant must return an access token without a refresh token."""
        r = requests.post(f"{AUTH_BASE}/token", data={
            "grant_type":    "client_credentials",
            "client_id":     CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "scope":         "read",
        })
        assert r.status_code == 200
        data = r.json()
        assert "access_token"  in data
        assert "refresh_token" not in data, (
            "Client credentials grant must not issue a refresh token"
        )
