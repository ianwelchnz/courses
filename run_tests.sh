#!/usr/bin/env bash
# run_tests.sh — start the OAuth servers and run the full test suite.
#
# Usage:
#   ./run_tests.sh              # test the insecure stack (default)
#   ./run_tests.sh secure       # test the secure reference implementation
#   ./run_tests.sh [auth_port] [resource_port] [client_port]
#
# The tests connect to already-running servers.  This script starts them
# for you and tears them down when pytest exits.

set -euo pipefail

# ---------------------------------------------------------------------------
# Determine which stack to test
# ---------------------------------------------------------------------------
MODE="${1:-insecure}"

case "$MODE" in
  secure)
    AUTH_DIR="oauth_server"
    AUTH_PORT=8000
    AUTH_CMD="server.py"

    RESOURCE_DIR="oauth_resource"
    RESOURCE_PORT=9001
    RESOURCE_CMD="app.py"

    CLIENT_DIR="oauth_client"
    CLIENT_PORT=9000
    CLIENT_CMD="app.py"
    ;;
  insecure|*)
    AUTH_DIR="oauth_server_insecure"
    AUTH_PORT=8001
    AUTH_CMD="server.py"

    RESOURCE_DIR="oauth_resource_insecure"
    RESOURCE_PORT=9003
    RESOURCE_CMD="app.py"

    CLIENT_DIR="oauth_client_insecure"
    CLIENT_PORT=9002
    CLIENT_CMD="app.py"
    ;;
esac

AUTH_BASE="http://localhost:${AUTH_PORT}"
RESOURCE_BASE="http://localhost:${RESOURCE_PORT}"
CLIENT_BASE="http://localhost:${CLIENT_PORT}"

REPO_ROOT="$(cd "$(dirname "$0")" && pwd)"

# ---------------------------------------------------------------------------
# Helper: wait for a port to become ready
# ---------------------------------------------------------------------------
wait_for() {
  local url="$1" label="$2"
  echo -n "  Waiting for ${label} (${url}) ..."
  for i in $(seq 1 30); do
    if curl -sf "${url}" >/dev/null 2>&1; then
      echo " ready"
      return 0
    fi
    sleep 0.5
  done
  echo " TIMEOUT"
  return 1
}

# ---------------------------------------------------------------------------
# Start servers
# ---------------------------------------------------------------------------
echo ""
echo "Starting ${MODE} stack..."

cd "${REPO_ROOT}/${AUTH_DIR}"
python "${AUTH_CMD}" >/tmp/oauth_auth.log 2>&1 &
AUTH_PID=$!

cd "${REPO_ROOT}/${RESOURCE_DIR}"
python "${RESOURCE_CMD}" >/tmp/oauth_resource.log 2>&1 &
RESOURCE_PID=$!

cd "${REPO_ROOT}/${CLIENT_DIR}"
python "${CLIENT_CMD}" >/tmp/oauth_client.log 2>&1 &
CLIENT_PID=$!

cd "${REPO_ROOT}"

# ---------------------------------------------------------------------------
# Cleanup on exit
# ---------------------------------------------------------------------------
cleanup() {
  echo ""
  echo "Stopping servers..."
  kill "${AUTH_PID}" "${RESOURCE_PID}" "${CLIENT_PID}" 2>/dev/null || true
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# Wait for servers to come up
# ---------------------------------------------------------------------------
wait_for "${AUTH_BASE}/jwks"   "auth server"     2>/dev/null || \
wait_for "${AUTH_BASE}/token"  "auth server"     2>/dev/null || true
wait_for "${RESOURCE_BASE}/api/me" "resource server" 2>/dev/null || true
wait_for "${CLIENT_BASE}/"    "client app"      2>/dev/null || true

# ---------------------------------------------------------------------------
# Run the tests
# ---------------------------------------------------------------------------
echo ""
echo "Running tests against:"
echo "  Auth server:     ${AUTH_BASE}"
echo "  Resource server: ${RESOURCE_BASE}"
echo "  Client:          ${CLIENT_BASE}"
echo ""

AUTH_BASE="${AUTH_BASE}" \
RESOURCE_BASE="${RESOURCE_BASE}" \
CLIENT_BASE="${CLIENT_BASE}" \
python -m pytest tests/ -v --tb=short "$@"
