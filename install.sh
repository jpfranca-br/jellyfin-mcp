#!/usr/bin/env bash
# Installs / updates the Jellyfin MCP connector behind Cloudflare Tunnel, with OAuth.
# Safe to re-run: keeps your settings, key and password.
#   RESET_PASSWORD=1 ./install.sh   → choose a new admin password
#   RESET_KEY=1 ./install.sh        → enter a new Jellyfin API key
set -euo pipefail
cd "$(dirname "$0")"

say() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
die() { printf '\033[1;31m%s\033[0m\n' "$*"; exit 1; }
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"

# ---------------------------------------------------------------- Docker
if ! command -v docker >/dev/null 2>&1; then
  say "Installing Docker"
  curl -fsSL https://get.docker.com | $SUDO sh
  $SUDO usermod -aG docker "$USER" || true
fi
DOCKER="docker"; docker info >/dev/null 2>&1 || DOCKER="$SUDO docker"
$DOCKER compose version >/dev/null 2>&1 || die "docker compose plugin missing"

touch .env; chmod 600 .env

get() { grep -E "^$1=" .env | head -1 | cut -d= -f2- || true; }
set_var() { { grep -vE "^$1=" .env || true; echo "$1=$2"; } > .env.tmp; mv .env.tmp .env; chmod 600 .env; }

# ---------------------------------------------------------------- settings
say "Settings"
CUR_DOMAIN="$(get DOMAIN)"
read -rp "Public hostname you'll route through the tunnel${CUR_DOMAIN:+ [$CUR_DOMAIN]}: " D
D="${D:-$CUR_DOMAIN}"; D="${D#https://}"; D="${D%%/*}"
[ -n "$D" ] || die "A hostname is required (e.g. jellyfin-mcp.example.com)"
set_var DOMAIN "$D"

CUR_BIND="$(get BIND)"; CUR_BIND="${CUR_BIND:-127.0.0.1:8081}"
echo "Where should the app listen for cloudflared?"
echo "  127.0.0.1:8081      if cloudflared runs directly on this VPS"
echo "  <internal-ip>:8081  if cloudflared runs in Docker or elsewhere on your network"
read -rp "Listen on [$CUR_BIND]: " B
B="${B:-$CUR_BIND}"
re='^[][0-9a-fA-F.:]+:[0-9]+$'; [[ "$B" =~ $re ]] || die "Use the form IP:PORT"
set_var BIND "$B"

CUR_JF="$(get JELLYFIN_URL)"
read -rp "Your Jellyfin server URL, as this machine reaches it${CUR_JF:+ [$CUR_JF]}: " J
J="${J:-$CUR_JF}"; J="${J%/}"
[[ "$J" =~ ^https?:// ]] || die "Use a full URL, e.g. https://jellyfin.example.com or http://192.168.1.10:8096"
curl -fsS --max-time 10 "$J/System/Info/Public" >/dev/null 2>&1 || die "Can't reach $J/System/Info/Public from this machine"
set_var JELLYFIN_URL "$J"

if [ -z "$(get JELLYFIN_API_KEY)" ] || [ "${RESET_KEY:-}" = 1 ]; then
  echo "Create an API key in Jellyfin: Dashboard → API Keys → + (name it e.g. claude)."
  read -rsp "Paste the Jellyfin API key, then Enter: " KEY; echo
  [ -n "$KEY" ] || die "No key given"
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H "Authorization: MediaBrowser Token=\"$KEY\"" "$J/System/Info")"
  [ "$code" = 200 ] || die "Jellyfin rejected that key (HTTP $code)"
  set_var JELLYFIN_API_KEY "$KEY"
  unset KEY
fi

CUR_USER="$(get JELLYFIN_USER)"
read -rp "Jellyfin user whose library/watch state to use (Enter = first admin)${CUR_USER:+ [$CUR_USER]}: " U
U="${U:-$CUR_USER}"
if [ -n "$U" ]; then set_var JELLYFIN_USER "$U"; else { grep -vE '^JELLYFIN_USER=' .env || true; } > .env.tmp; mv .env.tmp .env; chmod 600 .env; fi

say "Building the image"
$DOCKER compose build -q

if [ -z "$(get ADMIN_PASSWORD_HASH)" ] || [ "${RESET_PASSWORD:-}" = 1 ]; then
  echo "Choose an admin password. You'll type it once in the browser when connecting Claude."
  read -rsp "Admin password (min 10 chars): " P1; echo
  read -rsp "Repeat: " P2; echo
  [ "$P1" = "$P2" ] || die "Passwords don't match"
  HASH="$(printf '%s' "$P1" | $DOCKER compose run --rm -T --no-deps jellyfin-mcp node server.mjs hash-password)" || die "Could not hash password"
  unset P1 P2
  set_var ADMIN_PASSWORD_HASH "$HASH"
fi

# ---------------------------------------------------------------- start
say "Starting"
$DOCKER compose up -d --remove-orphans

for i in $(seq 1 20); do curl -fsS "http://$B/healthz" >/dev/null 2>&1 && break; sleep 1; done
curl -fsS "http://$B/healthz" >/dev/null 2>&1 && echo "App is up on http://$B" || die "App didn't start. See: $DOCKER compose logs jellyfin-mcp"

say "Checking https://$D"
if curl -fsS "https://$D/.well-known/oauth-protected-resource" >/dev/null 2>&1; then
  echo "Reachable through Cloudflare."
else
  cat <<EOF
Not reachable yet. In Cloudflare Zero Trust → Networks → Tunnels → (your tunnel)
→ Public Hostname → Add:
     Hostname: $D
     Service:  HTTP  →  $B
Do NOT put a Cloudflare Access policy on this hostname (Claude can't log in through it).
Then re-run this script, or just test: curl https://$D/healthz
EOF
fi

cat <<EOF

────────────────────────────────────────────────────────────
 In claude.ai → Settings → Connectors → Add custom connector:

   URL:  https://$D/mcp

 Leave the OAuth Client ID/Secret fields empty. Click Connect,
 a page opens — enter your admin password and click Allow.
────────────────────────────────────────────────────────────
 Logs:            $DOCKER compose logs -f jellyfin-mcp
 Disconnect all:  $DOCKER compose exec jellyfin-mcp rm -f /data/oauth.json && $DOCKER compose restart
 New password:    RESET_PASSWORD=1 ./install.sh
EOF
