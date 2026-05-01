# Deliberately Insecure OAuth Server — Vulnerability Index

This server is intentionally broken for educational use. Each vulnerability is
tagged with a short label (e.g. `[VULN-1]`) that appears in the source code.

> **Do not deploy this server anywhere real.**

---

## Vulnerability catalogue

| ID | Name | Location | CWE |
|----|------|----------|-----|
| VULN-1  | Predictable / sequential token generation | `store.py` | CWE-330 |
| VULN-2  | Refresh tokens stored in plaintext | `store.py` | CWE-312 |
| VULN-3  | Authorization codes are reusable (no single-use) | `store.py` | CWE-294 |
| VULN-4  | Tokens never expire | `store.py` | CWE-613 |
| VULN-5  | Client secret not verified | `server.py` | CWE-603 |
| VULN-6  | `redirect_uri` not validated — open redirect | `server.py` | CWE-601 |
| VULN-7  | `state` parameter ignored — CSRF possible | `server.py` | CWE-352 |
| VULN-8  | PKCE challenge silently ignored | `server.py` | CWE-287 |
| VULN-9  | Scope not validated — scope escalation | `server.py` | CWE-285 |
| VULN-10 | Refresh tokens not bound to a client | `server.py` | CWE-284 |
| VULN-11 | JWT signed with hardcoded weak secret (HS256) | `tokens.py` | CWE-321 |
| VULN-12 | JWT `alg: none` accepted | `tokens.py` | CWE-347 |
| VULN-13 | Verbose errors leak user/client existence | `server.py` | CWE-209 |
| VULN-14 | Refresh tokens are not rotated | `server.py` | CWE-613 |
| VULN-15 | Username enumeration via timing difference | `server.py` | CWE-203 |

---

## Attack scenarios

### Scenario A — Token forgery via `alg:none` (VULN-12)
Any attacker who obtains a valid JWT can strip the signature and change the
`sub` (user) or `scope` claim, then re-submit with `"alg":"none"`. The server
accepts it as valid.

```
header = base64({"alg":"none","typ":"JWT"})
payload = base64({"sub":"admin","scope":"admin read write","exp":9999999999,...})
token = header + "." + payload + "."   # empty signature
```

### Scenario B — CSRF account takeover (VULN-7)
Because `state` is ignored the attacker can construct an authorization URL,
trick the victim into visiting it, and then inject the resulting code into
their own session (or capture the redirect via a crafted `redirect_uri`).

### Scenario C — Refresh token theft & reuse (VULN-2 + VULN-10 + VULN-14)
Since refresh tokens are stored in plaintext, a database read gives an attacker
live tokens. Because tokens aren't rotated and aren't bound to a client, the
attacker can use them from any client forever (tokens don't expire either).

### Scenario D — Scope escalation (VULN-9)
The token endpoint accepts any `scope` value without checking it against the
client's registered scopes. A client registered for `read` can request
`read write admin` and receive a token with those scopes.

### Scenario E — Brute-force auth codes (VULN-1)
Authorization codes are `code_0001`, `code_0002`, etc. An attacker who sees one
code can enumerate nearby codes and exchange them before the (non-existent)
expiry window.
