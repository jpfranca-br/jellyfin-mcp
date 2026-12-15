#!/usr/bin/env bash
# End-to-end test against a fake Jellyfin API: OAuth (DCR, PKCE, refresh rotation) and every MCP tool.
# Needs: node 22+, python 3. No Docker, no real Jellyfin.
set -euo pipefail
cd "$(dirname "$0")/.."

DATA="$(mktemp -d)"
cleanup() { kill "${MOCK_PID:-}" "${SRV_PID:-}" 2>/dev/null || true; rm -rf "$DATA"; }
trap cleanup EXIT

HASH="$(printf 'correct horse battery' | node server.mjs hash-password)"

node tests/mock_jellyfin.mjs > "$DATA/mock.log" 2>&1 & MOCK_PID=$!
DATA_DIR="$DATA" PORT=8098 PUBLIC_URL=http://localhost:8098 ADMIN_PASSWORD_HASH="$HASH" \
  JELLYFIN_URL=http://localhost:9556 JELLYFIN_API_KEY=test-key \
  node server.mjs > "$DATA/server.log" 2>&1 & SRV_PID=$!

for i in $(seq 1 20); do curl -fsS localhost:8098/healthz >/dev/null 2>&1 && break; sleep 0.3; done
python3 tests/oauth_flow.py || { echo "--- server log"; cat "$DATA/server.log"; exit 1; }
grep -q "connected to Jellyfin as admin" "$DATA/server.log" && echo "PASS startup resolves the admin user"
