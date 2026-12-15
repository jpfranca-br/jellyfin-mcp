# Jellyfin MCP connector for Claude

## TL;DR

A small server that lets Claude (claude.ai, Claude Desktop, the mobile apps) **browse and search your Jellyfin library, see what's playing and control playback on your TVs, and run admin tasks** — as a custom connector, behind Cloudflare Tunnel, with an OAuth login. One Node file, no dependencies.

**1. Make a Jellyfin API key**: Jellyfin → **Dashboard → API Keys → +**, name it `claude`, copy it.

**2. Install the server** on a Linux machine that has Cloudflare Tunnel and Docker:
```bash
git clone https://github.com/jpfranca-br/jellyfin-mcp.git
cd jellyfin-mcp
./install.sh
```
It asks for this connector's hostname (`jellyfin-mcp.example.com`), the listen address (Enter for `127.0.0.1:8081`), your Jellyfin URL, the API key, which Jellyfin user to act as, and an admin password you choose.

**3. Add the hostname to Cloudflare Tunnel**: Zero Trust → **Networks → Tunnels** → your tunnel → **Public Hostname → Add** → `jellyfin-mcp.example.com` → `HTTP` → `localhost:8081`. No Cloudflare Access policy on it. Check: `curl https://jellyfin-mcp.example.com/healthz` prints `ok`.

**4. Connect Claude**: claude.ai → **Settings → Connectors → Add custom connector** → URL `https://jellyfin-mcp.example.com/mcp`, OAuth fields empty → **Connect** → enter your admin password → **Allow**.

Then ask things like *"what's new on Jellyfin?"*, *"play the next episode of Severance on the living room TV"*, *"is anything transcoding right now?"*, *"scan the library"*.

---

- [Tools](#tools)
- [How it works](#how-it-works)
- [Configuration](#configuration)
- [Security model](#security-model)
- [Operations](#operations)
- [Troubleshooting](#troubleshooting)
- [Development & tests](#development--tests)

## Tools

**Library**

| Tool | What it does |
|---|---|
| `search_library` | Search by title, or browse with filters: type, genre, year, person, watched/unwatched, favorites, minimum rating, library; any sort order; paging. |
| `get_item` | Full details: overview, cast and director, genres, runtime, ratings, audio and subtitle tracks, file path and size, watch state, IMDb/TMDb ids, a link to open it in Jellyfin and a poster URL. |
| `list_libraries` | Libraries with ids, item counts and folders on disk. |
| `latest_added` | Recently added, newest first. |
| `continue_watching` | In-progress items plus the next unwatched episode of each show. |
| `list_episodes` | Episodes of a series (or one season) with watch state. |
| `similar_items` | Recommendations from your own library. |
| `set_item_state` | Mark watched/unwatched, favorite/unfavorite (whole series or season too). |

**Playback**

| Tool | What it does |
|---|---|
| `list_sessions` | Who is watching what on which device, progress, direct play vs transcoding (with reasons), and whether the device can be remote-controlled. |
| `play_on_device` | Play items on a device: now, next, last, shuffle or instant mix; optional start position. |
| `control_playback` | Pause, resume, stop, seek, next/previous, rewind, fast-forward. |
| `send_message` | Show a message on a device's screen. |

**Admin**

| Tool | What it does |
|---|---|
| `server_status` | Version, OS, pending restart/update, item counts, active and transcoding streams, running and failed tasks, warnings/errors from the last 24 h. |
| `scan_library` | Scan all libraries, or refresh one item's metadata and images. |
| `scheduled_tasks` | List tasks with state and last result; start or stop one (by id, key or name). |
| `activity_log` | Recent logins, playback, failed logins, plugin and task events. |
| `manage_users` | List users; create, disable or enable one. It won't disable the user the connector acts as, or the last active admin. There is no delete. |

Remote control works on clients that support it (Jellyfin for Android TV, Tizen, webOS, Android, iOS, Kodi with the add-on…) while the app is open. A browser tab usually is not controllable.

## How it works

```
Claude ──HTTPS──▶ Cloudflare ──tunnel──▶ cloudflared ──▶ jellyfin-mcp :8081 ──▶ Jellyfin API
                                                          (OAuth, MCP)          (API key)
```

- **MCP** over Streamable HTTP at `/mcp`: JSON-RPC (2024-11-05 → 2025-11-25) and the stateless 2026-07-28 revision.
- **OAuth 2.1**: dynamic client registration, PKCE S256, rotating refresh tokens. Claude registers itself; you approve once by typing the admin password. Tokens are stored hashed in `/data/oauth.json`.
- **Jellyfin** is called with the API key in the `Authorization: MediaBrowser Token="…"` header. API keys have admin rights. Per-user things (watch state, favorites, resume, next up) use the user set in `JELLYFIN_USER`, or the first administrator.
- Results come back as compact text, not raw JSON, to keep Claude's context small. Every item line carries `id=…` for follow-up calls.

## Configuration

`install.sh` writes `.env` (mode 600). Every setting is documented in [.env.example](.env.example).

| Variable | Meaning |
|---|---|
| `DOMAIN` | Public hostname of this connector (no `https://`). |
| `BIND` | Host address the container publishes, for cloudflared. Default `127.0.0.1:8081`, so it can sit next to another connector on 8080. |
| `JELLYFIN_URL` | Jellyfin as this machine reaches it: public URL, or LAN URL if it runs on the same network. |
| `JELLYFIN_API_KEY` | From Dashboard → API Keys. |
| `JELLYFIN_USER` | Optional. Whose library and watch state to use. |
| `ADMIN_PASSWORD_HASH` | scrypt hash of the consent-page password. |
| `EXTRA_REDIRECT_URIS` | Optional extra OAuth redirect URIs. claude.ai, claude.com and loopback are always allowed. |

## Security model

- Nothing reaches Jellyfin without a valid OAuth access token, and getting one requires the admin password (10 failed logins in 15 minutes lock the page).
- The Jellyfin API key never leaves the server and isn't shown to Claude.
- The key is admin-level, so a connected Claude can do anything the tools expose. The tools deliberately leave out deleting media and deleting users. The server's instructions ask Claude to confirm before creating or disabling users or interrupting someone else's playback.
- Don't put a Cloudflare Access policy on the connector's hostname (Claude can't pass it); the OAuth login is the gate.
- To revoke every connected client: `docker compose exec jellyfin-mcp rm -f /data/oauth.json && docker compose restart`. To revoke Jellyfin access entirely, delete the API key in Jellyfin.

## Operations

```bash
docker compose logs -f jellyfin-mcp      # logs
git pull && ./install.sh                 # update (keeps settings)
RESET_KEY=1 ./install.sh                 # new Jellyfin API key
RESET_PASSWORD=1 ./install.sh            # new admin password
```

## Troubleshooting

- **`install.sh` says it can't reach Jellyfin**: test `curl https://jellyfin.example.com/System/Info/Public` from that machine. If Jellyfin is behind Cloudflare Access, use its LAN address instead, or run this connector on the same network.
- **Claude says the connector failed to connect**: `curl https://jellyfin-mcp.example.com/.well-known/oauth-protected-resource` must return JSON. If not, check the tunnel's public hostname and that the container is up.
- **"can't be remote-controlled"**: open the Jellyfin app on that device (not the browser) and call `list_sessions` again.
- **New tools don't show up in Claude after an update**: start a new chat, or disconnect and reconnect the connector.

## Development & tests

```bash
./tests/run.sh
```
Starts a fake Jellyfin (`tests/mock_jellyfin.mjs`) and the server, then runs the whole OAuth flow and every tool. Needs Node 22+ and Python 3; no Docker or real Jellyfin.

Layout: `server.mjs` (everything), `install.sh`, `Dockerfile`, `docker-compose.yml`, `.env.example`, `tests/`.
