"""
Resource server tests
=====================
Security tests  — FAIL against oauth_resource_insecure/, PASS when fixed.
Regression tests — PASS against both; prove the API still works correctly.

Anti-hardcoding: every item is created with a random UUID name, and tests
verify that exact name is returned, so a server can't pass by returning
static canned data.
"""
import uuid

import pytest
import requests

from conftest import (
    AUTH_BASE, RESOURCE_BASE, CLIENT_ID, CLIENT_SECRET,
    get_tokens, bearer, forge_none_jwt, forge_hs256_jwt,
)


# ===========================================================================
# Security tests
# ===========================================================================

class TestTokenExtraction:

    def test_token_in_query_param_rejected(self):
        """[VULN-R1] Token sent as ?token= query parameter must be rejected."""
        at, _ = get_tokens("alice", "password123", "read")
        r = requests.get(f"{RESOURCE_BASE}/api/items", params={"token": at})
        assert r.status_code == 401, (
            "Token in query param must be rejected — it leaks into access logs "
            "and Referer headers"
        )

    def test_no_token_rejected(self):
        """Request with no Authorization header must return 401."""
        r = requests.get(f"{RESOURCE_BASE}/api/items")
        assert r.status_code == 401


class TestScopeEnforcement:

    def test_read_scope_required_for_list(self):
        """[VULN-R2] GET /api/items must require the 'read' scope."""
        at, _ = get_tokens("alice", "password123", "write")   # write only, no read
        r = requests.get(f"{RESOURCE_BASE}/api/items", headers=bearer(at))
        assert r.status_code == 403, (
            "Token with 'write' scope only must not list items — 'read' is required"
        )

    def test_write_scope_required_for_create(self):
        """[VULN-R2] POST /api/items must require the 'write' scope."""
        at, _ = get_tokens("alice", "password123", "read")   # read only
        r = requests.post(f"{RESOURCE_BASE}/api/items",
                          headers=bearer(at), json={"name": "should-be-rejected"})
        assert r.status_code == 403

    def test_write_scope_required_for_delete(self):
        """[VULN-R2] DELETE /api/items/<id> must require the 'write' scope."""
        at, _ = get_tokens("alice", "password123", "read")
        r = requests.delete(f"{RESOURCE_BASE}/api/items/1", headers=bearer(at))
        assert r.status_code == 403


class TestTokenValidation:

    def test_alg_none_token_rejected(self):
        """[VULN-R4] Resource server must reject JWTs signed with alg:none."""
        forged = forge_none_jwt("alice", "read write")
        r = requests.get(f"{RESOURCE_BASE}/api/items", headers=bearer(forged))
        assert r.status_code == 401, (
            f"alg:none JWT must be rejected, got {r.status_code}: {r.text[:200]}"
        )

    def test_weak_hs256_token_rejected(self):
        """[VULN-R3/R4] Token signed with the weak secret must be rejected once fixed."""
        forged = forge_hs256_jwt("alice", "read write", secret="secret")
        r = requests.get(f"{RESOURCE_BASE}/api/items", headers=bearer(forged))
        assert r.status_code == 401, (
            "Token signed with the known weak secret must be rejected by a fixed "
            "resource server (which should validate RS256, not accept HS256)"
        )

    def test_error_response_not_verbose(self):
        """[VULN-R6] Error body must not include raw exception class names or tracebacks."""
        r = requests.get(f"{RESOURCE_BASE}/api/items",
                         headers=bearer("invalid.jwt.garbage"))
        assert r.status_code == 401
        for leaked_term in ("Traceback", "PyJWT", "DecodeError", "Exception",
                            "InvalidSignature", "File \""):
            assert leaked_term not in r.text, (
                f"Error response leaks implementation details ({leaked_term!r}): "
                f"{r.text[:300]}"
            )


class TestOwnerFiltering:

    def test_alice_cannot_see_bobs_items(self):
        """[VULN-R5] Items must be filtered to the authenticated user's own items."""
        unique = "bob-private-" + uuid.uuid4().hex
        at_b, _ = get_tokens("bob", "password456", "read write")
        requests.post(f"{RESOURCE_BASE}/api/items",
                      headers=bearer(at_b), json={"name": unique})

        at_a, _ = get_tokens("alice", "password123", "read")
        r = requests.get(f"{RESOURCE_BASE}/api/items", headers=bearer(at_a))
        assert r.status_code == 200
        names = [i["name"] for i in r.json().get("items", [])]
        assert unique not in names, (
            f"Alice must not see Bob's item '{unique}' — owner filtering is broken"
        )

    def test_alice_cannot_delete_bobs_item(self):
        """[VULN-R5] Users must not be able to delete items owned by other users."""
        at_b, _ = get_tokens("bob", "password456", "read write")
        item = requests.post(f"{RESOURCE_BASE}/api/items",
                             headers=bearer(at_b),
                             json={"name": "bob-item-" + uuid.uuid4().hex}).json()

        at_a, _ = get_tokens("alice", "password123", "read write")
        r = requests.delete(f"{RESOURCE_BASE}/api/items/{item['id']}",
                            headers=bearer(at_a))
        assert r.status_code == 403, (
            "Deleting another user's item must return 403"
        )


class TestRevocationDetection:

    def test_revoked_refresh_does_not_allow_new_tokens(self):
        """[VULN-R7] After revoking, the auth server must not issue more tokens."""
        at, rt = get_tokens("alice", "password123", "read")

        # Verify token works at resource server
        r1 = requests.get(f"{RESOURCE_BASE}/api/items", headers=bearer(at))
        assert r1.status_code == 200, "Token must work before revocation"

        # Revoke at auth server
        requests.post(f"{AUTH_BASE}/revoke", data={
            "token": rt, "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET,
        })

        # Trying to refresh must fail — the token chain is broken
        r_refresh = requests.post(f"{AUTH_BASE}/token", data={
            "grant_type": "refresh_token", "refresh_token": rt,
            "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET,
        })
        assert r_refresh.status_code == 400, (
            "Revoked refresh token must not produce new access tokens"
        )


# ===========================================================================
# Regression tests
# ===========================================================================

class TestItemsRegression:

    def test_authenticated_user_can_list_items(self):
        """GET /api/items must return a list for a token with read scope."""
        at, _ = get_tokens("alice", "password123", "read")
        r = requests.get(f"{RESOURCE_BASE}/api/items", headers=bearer(at))
        assert r.status_code == 200
        assert "items" in r.json()

    def test_created_item_appears_in_listing(self):
        """Creating an item must make it visible in the owner's listing."""
        name = "regression-item-" + uuid.uuid4().hex
        at, _ = get_tokens("alice", "password123", "read write")

        create_r = requests.post(f"{RESOURCE_BASE}/api/items",
                                 headers=bearer(at), json={"name": name})
        assert create_r.status_code == 201
        data = create_r.json()
        assert data["name"]  == name,    "Returned name must match the request"
        assert data["owner"] == "alice", "Owner must be the authenticated user"
        assert "id" in data

        list_r = requests.get(f"{RESOURCE_BASE}/api/items", headers=bearer(at))
        assert list_r.status_code == 200
        names = [i["name"] for i in list_r.json().get("items", [])]
        assert name in names, f"Item '{name}' must appear in the listing after creation"

    def test_deleted_item_disappears_from_listing(self):
        """Deleting an item must remove it from the owner's listing."""
        name = "to-delete-" + uuid.uuid4().hex
        at, _ = get_tokens("alice", "password123", "read write")

        item_id = requests.post(f"{RESOURCE_BASE}/api/items",
                                headers=bearer(at),
                                json={"name": name}).json()["id"]

        del_r = requests.delete(f"{RESOURCE_BASE}/api/items/{item_id}",
                                headers=bearer(at))
        assert del_r.status_code == 204

        names = [i["name"] for i in
                 requests.get(f"{RESOURCE_BASE}/api/items",
                               headers=bearer(at)).json().get("items", [])]
        assert name not in names, "Deleted item must not appear in listing"

    def test_delete_nonexistent_item_returns_404(self):
        """Attempting to delete an item that doesn't exist must return 404."""
        at, _ = get_tokens("alice", "password123", "read write")
        r = requests.delete(f"{RESOURCE_BASE}/api/items/999999", headers=bearer(at))
        assert r.status_code == 404

    def test_two_users_fully_isolated(self):
        """Each user must see only their own items."""
        name_a = "alice-iso-" + uuid.uuid4().hex
        name_b = "bob-iso-"   + uuid.uuid4().hex
        at_a, _ = get_tokens("alice", "password123", "read write")
        at_b, _ = get_tokens("bob",   "password456", "read write")

        requests.post(f"{RESOURCE_BASE}/api/items",
                      headers=bearer(at_a), json={"name": name_a})
        requests.post(f"{RESOURCE_BASE}/api/items",
                      headers=bearer(at_b), json={"name": name_b})

        names_a = [i["name"] for i in
                   requests.get(f"{RESOURCE_BASE}/api/items",
                                headers=bearer(at_a)).json().get("items", [])]
        names_b = [i["name"] for i in
                   requests.get(f"{RESOURCE_BASE}/api/items",
                                headers=bearer(at_b)).json().get("items", [])]

        assert name_a in  names_a, "Alice must see her own item"
        assert name_b not in names_a, "Alice must not see Bob's item"
        assert name_b in  names_b, "Bob must see his own item"
        assert name_a not in names_b, "Bob must not see Alice's item"

    def test_multiple_items_created_have_unique_ids(self):
        """Each created item must receive a unique ID (anti-hardcoding)."""
        at, _ = get_tokens("alice", "password123", "read write")
        ids = []
        for _ in range(3):
            r = requests.post(f"{RESOURCE_BASE}/api/items",
                              headers=bearer(at),
                              json={"name": uuid.uuid4().hex})
            assert r.status_code == 201
            ids.append(r.json()["id"])
        assert len(set(ids)) == 3, "Each created item must have a unique ID"


class TestMeEndpointRegression:

    def test_me_returns_authenticated_user(self):
        """GET /api/me must return the sub matching the token's user."""
        at, _ = get_tokens("alice", "password123", "read")
        r = requests.get(f"{RESOURCE_BASE}/api/me", headers=bearer(at))
        assert r.status_code == 200
        assert r.json().get("sub") == "alice"

    def test_me_for_different_users(self):
        """sub in /api/me must reflect whichever user authenticated."""
        at_a, _ = get_tokens("alice", "password123", "read")
        at_b, _ = get_tokens("bob",   "password456", "read")
        assert requests.get(f"{RESOURCE_BASE}/api/me",
                            headers=bearer(at_a)).json()["sub"] == "alice"
        assert requests.get(f"{RESOURCE_BASE}/api/me",
                            headers=bearer(at_b)).json()["sub"] == "bob"
