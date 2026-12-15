// Jellyfin MCP connector for Claude
// Node.js server for a VPS or home server behind Cloudflare Tunnel. No dependencies.
//
// Auth: OAuth 2.1 (Dynamic Client Registration + PKCE S256). Claude registers itself,
//       you approve once on a login page with your admin password.
//
// Tools: library (search_library, get_item, list_libraries, latest_added, continue_watching, list_episodes,
//        similar_items, set_item_state), playback (list_sessions, play_on_device, control_playback, send_message),
//        admin (server_status, scan_library, scheduled_tasks, activity_log, manage_users)
//
// Routes:
//   POST /mcp                                     MCP endpoint (Bearer token required)
//   GET  /.well-known/oauth-protected-resource    RFC 9728 metadata
//   GET  /.well-known/oauth-authorization-server  RFC 8414 metadata
//   POST /register                                RFC 7591 dynamic client registration
//   GET|POST /authorize                           login / consent page
//   POST /token                                   code + refresh_token grants
//   GET  /healthz
//
// CLI: node server.mjs hash-password   (reads a password on stdin, prints its hash)

import http from "node:http";
import fsp from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";

// ---------------------------------------------------------------- password hashing (also used by install.sh)

function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(pw, salt, 32, { N: 16384, r: 8, p: 1 });
  return `scrypt.${salt.toString("hex")}.${hash.toString("hex")}`;
}
function verifyPassword(pw, stored) {
  const [alg, saltHex, hashHex] = String(stored || "").split(".");
  if (alg !== "scrypt" || !saltHex || !hashHex) return false;
  const hash = crypto.scryptSync(String(pw), Buffer.from(saltHex, "hex"), 32, { N: 16384, r: 8, p: 1 });
  return crypto.timingSafeEqual(hash, Buffer.from(hashHex, "hex"));
}

if (process.argv[2] === "hash-password") {
  let input = "";
  for await (const c of process.stdin) input += c;
  const pw = input.replace(/\r?\n$/, "");
  if (pw.length < 10) {
    console.error("Password must be at least 10 characters");
    process.exit(1);
  }
  console.log(hashPassword(pw));
  process.exit(0);
}


// ---------------------------------------------------------------- config

const PORT = Number(process.env.PORT || 8080);
const DATA = process.env.DATA_DIR || "/data";
const OAUTH_DB = path.join(DATA, "oauth.json");
const PUBLIC_URL = (process.env.PUBLIC_URL || `http://localhost:${PORT}`).replace(/\/$/, "");
const MCP_URL = `${PUBLIC_URL}/mcp`;
const JELLYFIN_URL = String(process.env.JELLYFIN_URL || "").replace(/\/+$/, "");
const JELLYFIN_API_KEY = process.env.JELLYFIN_API_KEY;
const JELLYFIN_USER = process.env.JELLYFIN_USER || ""; // whose library, watch state and favorites; default: first admin
const ADMIN_PASSWORD_HASH = process.env.ADMIN_PASSWORD_HASH;
const ACCESS_TTL = 60 * 60 * 1000; // 1 h
const REFRESH_TTL = 30 * 24 * 60 * 60 * 1000; // 30 days, rotated on use
const ALLOWED_REDIRECTS = [
  "https://claude.ai/api/mcp/auth_callback",
  "https://claude.com/api/mcp/auth_callback",
  ...String(process.env.EXTRA_REDIRECT_URIS || "").split(",").map((s) => s.trim()).filter(Boolean),
];

if (!JELLYFIN_URL || !JELLYFIN_API_KEY || !ADMIN_PASSWORD_HASH) {
  console.error("JELLYFIN_URL, JELLYFIN_API_KEY and ADMIN_PASSWORD_HASH must be set");
  process.exit(1);
}

const SERVER_INFO = { name: "jellyfin", version: "1.0.0" };
const PROTOCOLS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]; // legacy: initialize handshake
const MODERN = ["2026-07-28"]; // stateless: version and capabilities in every request's _meta
const K = {
  version: "io.modelcontextprotocol/protocolVersion",
  caps: "io.modelcontextprotocol/clientCapabilities",
  serverInfo: "io.modelcontextprotocol/serverInfo",
};
const INSTRUCTIONS =
  "Jellyfin media server: browse and search the library, see what's playing and control playback on devices, and run admin tasks. " +
  "Find item ids with search_library (or latest_added / continue_watching), then use get_item, play_on_device, set_item_state. " +
  "To play something: list_sessions to find a controllable device (the TV must have the Jellyfin app open), then play_on_device. " +
  "Ask the user before deleting or disabling anything, creating users, or interrupting someone else's playback.";

// ---------------------------------------------------------------- Jellyfin client

const TICKS = 10_000_000; // Jellyfin time unit: 100 ns
let USER_ID = null;
let USER_NAME = null;
let SERVER_ID = null;

async function jf(method, p, { query, body } = {}) {
  const u = new URL(JELLYFIN_URL + p);
  for (const [k, v] of Object.entries(query || {})) {
    if (v === undefined || v === null || v === "" || (Array.isArray(v) && !v.length)) continue;
    u.searchParams.set(k, Array.isArray(v) ? v.join(",") : String(v));
  }
  const ctrl = AbortSignal.timeout(30_000);
  const r = await fetch(u, {
    method,
    signal: ctrl,
    headers: {
      authorization: `MediaBrowser Client="jellyfin-mcp", Device="mcp", DeviceId="jellyfin-mcp", Version="1.0.0", Token="${JELLYFIN_API_KEY}"`,
      accept: "application/json",
      ...(body !== undefined ? { "content-type": "application/json" } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  if (!r.ok) {
    let msg = text.slice(0, 300);
    try {
      const j = JSON.parse(text);
      msg = j.detail || j.title || j.message || msg;
    } catch {}
    throw new Error(`Jellyfin ${method} ${p} → HTTP ${r.status}${msg ? `: ${msg}` : ""}`);
  }
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

async function ensureUser() {
  if (USER_ID) return USER_ID;
  const users = await jf("GET", "/Users");
  const u = JELLYFIN_USER
    ? users.find((x) => x.Name.toLowerCase() === JELLYFIN_USER.toLowerCase() || x.Id === JELLYFIN_USER)
    : users.find((x) => x.Policy?.IsAdministrator) || users[0];
  if (!u) throw new Error(JELLYFIN_USER ? `Jellyfin user "${JELLYFIN_USER}" not found` : "No Jellyfin users found");
  USER_ID = u.Id;
  USER_NAME = u.Name;
  return USER_ID;
}

async function serverId() {
  if (SERVER_ID) return SERVER_ID;
  const info = await jf("GET", "/System/Info/Public");
  SERVER_ID = info?.Id || "";
  return SERVER_ID;
}

// ---------------------------------------------------------------- formatting

const text = (s) => ({ content: [{ type: "text", text: s }] });
const toolError = (msg) => ({ content: [{ type: "text", text: msg }], isError: true });
const rpcError = (code, message) => Object.assign(new Error(message), { rpc: { code, message } });

function dur(ticks) {
  if (!ticks) return "";
  let s = Math.round(ticks / TICKS);
  const h = Math.floor(s / 3600);
  s -= h * 3600;
  const m = Math.floor(s / 60);
  s -= m * 60;
  return h ? `${h}h${String(m).padStart(2, "0")}m` : `${m}m${String(s).padStart(2, "0")}s`;
}
const pad2 = (n) => String(n ?? "?").padStart(2, "0");

function itemTitle(i) {
  if (i.Type === "Episode") {
    const num = i.IndexNumber != null ? `${i.ParentIndexNumber != null ? `S${pad2(i.ParentIndexNumber)}` : ""}E${pad2(i.IndexNumber)}` : "";
    if (!i.SeriesName) return `${i.Name}${num && !i.Name.includes(num) ? ` (${num})` : ""}`; // episode not linked to a series
    return `${i.SeriesName}${num ? ` ${num}` : ""} "${i.Name}"`;
  }
  if (i.Type === "Season") return `${i.SeriesName || ""} — ${i.Name}`.trim();
  if (i.Type === "Audio") return `${(i.Artists || []).join(", ") || i.AlbumArtist || "?"} — ${i.Name}${i.Album ? ` (${i.Album})` : ""}`;
  return `${i.Name}${i.ProductionYear ? ` (${i.ProductionYear})` : ""}`;
}

function itemLine(i) {
  const bits = [i.Type];
  if (i.RunTimeTicks) bits.push(dur(i.RunTimeTicks));
  if (i.CommunityRating) bits.push(`★${Number(i.CommunityRating).toFixed(1)}`);
  if (i.OfficialRating) bits.push(i.OfficialRating);
  const ud = i.UserData || {};
  if (ud.Played) bits.push("watched");
  else if (ud.PlaybackPositionTicks > 0) bits.push(`resume at ${dur(ud.PlaybackPositionTicks)}${ud.PlayedPercentage ? ` (${Math.round(ud.PlayedPercentage)}%)` : ""}`);
  if (i.Type === "Series" && ud.UnplayedItemCount != null) bits.push(`${ud.UnplayedItemCount} unwatched`);
  if (ud.IsFavorite) bits.push("♥");
  return `- ${itemTitle(i)} [${bits.join(", ")}] id=${i.Id}`;
}

function listResult(header, items, total) {
  if (!items?.length) return text(`${header}: nothing found.`);
  const more = total != null && total > items.length ? ` (showing ${items.length} of ${total})` : "";
  return text(`${header}${more}:\n${items.map(itemLine).join("\n")}`);
}

const LIST_FIELDS = ["PrimaryImageAspectRatio", "ProductionYear", "OfficialRating", "CommunityRating"];

// ---------------------------------------------------------------- tools

const ITEM_TYPES = ["Movie", "Series", "Season", "Episode", "BoxSet", "MusicAlbum", "MusicArtist", "Audio", "MusicVideo", "Video", "Book", "AudioBook", "Photo", "Playlist", "LiveTvChannel", "Person"];
const SORTS = ["Name", "SortName", "DateCreated", "PremiereDate", "ProductionYear", "CommunityRating", "CriticRating", "DatePlayed", "PlayCount", "Runtime", "Random"];
const id = { type: "string", description: "Item id from another tool's result (id=…)." };
const session_id = { type: "string", description: "Session id from list_sessions." };

const TOOLS = [
  // library
  {
    name: "search_library",
    description:
      "Search or browse the Jellyfin library. All filters are optional and combine. Without query it browses (e.g. all unwatched " +
      "movies from the 90s sorted by rating). Returns titles with ids for the other tools.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Text to search for in titles." },
        types: { type: "array", items: { type: "string", enum: ITEM_TYPES }, description: "Item types to include, e.g. [\"Movie\"] or [\"Series\"]." },
        genres: { type: "array", items: { type: "string" } },
        years: { type: "array", items: { type: "integer" } },
        person: { type: "string", description: "Actor or director name." },
        played: { type: "boolean", description: "true = only watched, false = only unwatched." },
        favorite: { type: "boolean", description: "true = only favorites." },
        min_rating: { type: "number", description: "Minimum community rating (0–10)." },
        library_id: { type: "string", description: "Limit to one library (from list_libraries), or a folder/series/season/album id." },
        sort_by: { type: "string", enum: SORTS, default: "SortName" },
        sort_order: { type: "string", enum: ["Ascending", "Descending"], default: "Ascending" },
        limit: { type: "integer", minimum: 1, maximum: 200, default: 30 },
        start: { type: "integer", minimum: 0, default: 0, description: "Offset, for paging." },
      },
    },
  },
  {
    name: "get_item",
    description: "Details of one item: overview, genres, people, runtime, audio/subtitle tracks, file path, watch state, and a link to open it in Jellyfin.",
    inputSchema: { type: "object", properties: { item_id: id }, required: ["item_id"] },
  },
  {
    name: "list_libraries",
    description: "List the libraries (Movies, Shows, Music…) with their ids and item counts.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "latest_added",
    description: "Recently added items, newest first (episodes are grouped by series).",
    inputSchema: {
      type: "object",
      properties: {
        types: { type: "array", items: { type: "string", enum: ITEM_TYPES } },
        library_id: { type: "string" },
        limit: { type: "integer", minimum: 1, maximum: 100, default: 20 },
      },
    },
  },
  {
    name: "continue_watching",
    description: "What to watch next: items in progress (resume) and the next unwatched episode of each series being watched (next up).",
    inputSchema: { type: "object", properties: { limit: { type: "integer", minimum: 1, maximum: 50, default: 15 } } },
  },
  {
    name: "list_episodes",
    description: "Episodes of a series, optionally one season, with watch state.",
    inputSchema: {
      type: "object",
      properties: { series_id: { type: "string" }, season: { type: "integer", description: "Season number; omit for all." } },
      required: ["series_id"],
    },
  },
  {
    name: "similar_items",
    description: "Items in the library similar to a given one (recommendations).",
    inputSchema: { type: "object", properties: { item_id: id, limit: { type: "integer", minimum: 1, maximum: 50, default: 12 } }, required: ["item_id"] },
  },
  {
    name: "set_item_state",
    description: "Mark an item watched/unwatched and/or favorite/unfavorite. For a series or season it applies to all its episodes.",
    inputSchema: {
      type: "object",
      properties: { item_id: id, played: { type: "boolean" }, favorite: { type: "boolean" } },
      required: ["item_id"],
    },
  },
  // playback
  {
    name: "list_sessions",
    description: "Devices connected to Jellyfin right now: who is watching what, progress, play method (direct or transcoding), and whether the device can be remote-controlled.",
    inputSchema: {
      type: "object",
      properties: { active_minutes: { type: "integer", minimum: 1, maximum: 1440, default: 15, description: "Only sessions active within this many minutes." } },
    },
  },
  {
    name: "play_on_device",
    description:
      "Start playing items on a device (session). The device must be controllable (see list_sessions), e.g. a TV or phone with the Jellyfin app open. " +
      "For a series or season, pass its episodes' ids (list_episodes) or the series id with mode Shuffle.",
    inputSchema: {
      type: "object",
      properties: {
        session_id,
        item_ids: { type: "array", items: { type: "string" }, minItems: 1 },
        mode: { type: "string", enum: ["PlayNow", "PlayNext", "PlayLast", "PlayShuffle", "PlayInstantMix"], default: "PlayNow" },
        start_seconds: { type: "number", description: "Start position in the first item, in seconds. Omit to resume where it was left off." },
      },
      required: ["session_id", "item_ids"],
    },
  },
  {
    name: "control_playback",
    description: "Pause, resume, stop, seek or skip on a device that is playing.",
    inputSchema: {
      type: "object",
      properties: {
        session_id,
        command: { type: "string", enum: ["Pause", "Unpause", "PlayPause", "Stop", "Seek", "NextTrack", "PreviousTrack", "Rewind", "FastForward"] },
        seek_seconds: { type: "number", description: "For Seek: absolute position in seconds." },
      },
      required: ["session_id", "command"],
    },
  },
  {
    name: "send_message",
    description: "Show a message on a device's screen.",
    inputSchema: {
      type: "object",
      properties: {
        session_id,
        text: { type: "string" },
        header: { type: "string", default: "Message" },
        seconds: { type: "integer", minimum: 1, maximum: 120, default: 8 },
      },
      required: ["session_id", "text"],
    },
  },
  // admin
  {
    name: "server_status",
    description: "Server health at a glance: version, OS, item counts, active streams, running tasks, pending restart, and recent warnings/errors in the activity log.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "scan_library",
    description: "Scan all libraries for new or changed files, or refresh metadata/images for one item (movie, series, album…).",
    inputSchema: {
      type: "object",
      properties: {
        item_id: { type: "string", description: "Omit to scan all libraries." },
        replace_metadata: { type: "boolean", default: false, description: "With item_id: re-download all metadata and images instead of only filling gaps." },
      },
    },
  },
  {
    name: "scheduled_tasks",
    description: "List Jellyfin's scheduled tasks (library scan, trickplay, cleanup, plugin updates…) with state and last result, or start/stop one.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["list", "run", "stop"], default: "list" },
        task: { type: "string", description: "For run/stop: the task id, key or exact name from list." },
      },
    },
  },
  {
    name: "activity_log",
    description: "Recent server activity: logins, playback started/stopped, failed logins, plugin and task events.",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", minimum: 1, maximum: 100, default: 25 },
        hours: { type: "integer", minimum: 1, description: "Only entries from the last N hours." },
        only_warnings: { type: "boolean", default: false },
      },
    },
  },
  {
    name: "manage_users",
    description:
      "List Jellyfin users (admin, disabled, last activity), create a user, or enable/disable one. Confirm with the person before creating or disabling.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["list", "create", "disable", "enable"], default: "list" },
        name: { type: "string", description: "User name (for create, or to pick the user for enable/disable)." },
        password: { type: "string", description: "For create: the new user's password (optional; can be set later in Jellyfin)." },
      },
    },
  },
];

async function callTool(name, args) {
  const fn = {
    search_library: searchLibrary,
    get_item: getItem,
    list_libraries: listLibraries,
    latest_added: latestAdded,
    continue_watching: continueWatching,
    list_episodes: listEpisodes,
    similar_items: similarItems,
    set_item_state: setItemState,
    list_sessions: listSessions,
    play_on_device: playOnDevice,
    control_playback: controlPlayback,
    send_message: sendMessage,
    server_status: serverStatus,
    scan_library: scanLibrary,
    scheduled_tasks: scheduledTasks,
    activity_log: activityLog,
    manage_users: manageUsers,
  }[name];
  if (!fn) throw rpcError(-32602, `Unknown tool: ${name}`);
  return fn(args || {});
}

const need = (v, what) => {
  if (v === undefined || v === null || v === "") throw new Error(`${what} is required`);
  return v;
};
const clamp = (n, lo, hi, d) => Math.min(hi, Math.max(lo, Number.isFinite(Number(n)) ? Number(n) : d));

// ---------------------------------------------------------------- library

async function searchLibrary(a) {
  const userId = await ensureUser();
  const filters = [];
  if (a.played === true) filters.push("IsPlayed");
  if (a.played === false) filters.push("IsUnplayed");
  if (a.favorite === true) filters.push("IsFavorite");
  const types = a.types?.length ? a.types : a.query ? [] : ["Movie", "Series"];
  const limit = clamp(a.limit, 1, 200, 30);
  const r = await jf("GET", "/Items", {
    query: {
      userId,
      searchTerm: a.query,
      includeItemTypes: types,
      genres: (a.genres || []).join("|"),
      years: a.years,
      person: a.person,
      filters,
      minCommunityRating: a.min_rating,
      parentId: a.library_id,
      recursive: true,
      sortBy: a.sort_by || (a.query ? undefined : "SortName"),
      sortOrder: a.sort_order || "Ascending",
      limit,
      startIndex: clamp(a.start, 0, 1e9, 0),
      fields: LIST_FIELDS,
      enableUserData: true,
      enableImages: false,
      enableTotalRecordCount: true,
    },
  });
  return listResult(a.query ? `Results for "${a.query}"` : "Library", r.Items, r.TotalRecordCount);
}

async function getItem(a) {
  const userId = await ensureUser();
  const i = await jf("GET", `/Items/${encodeURIComponent(need(a.item_id, "item_id"))}`, { query: { userId } });
  const out = [`# ${itemTitle(i)}`, `Type: ${i.Type} · id=${i.Id}`];
  if (i.OriginalTitle && i.OriginalTitle !== i.Name) out.push(`Original title: ${i.OriginalTitle}`);
  if (i.Taglines?.length) out.push(`Tagline: ${i.Taglines[0]}`);
  const facts = [];
  if (i.PremiereDate) facts.push(`released ${i.PremiereDate.slice(0, 10)}`);
  if (i.RunTimeTicks) facts.push(dur(i.RunTimeTicks));
  if (i.OfficialRating) facts.push(i.OfficialRating);
  if (i.CommunityRating) facts.push(`community ★${Number(i.CommunityRating).toFixed(1)}`);
  if (i.CriticRating) facts.push(`critics ${i.CriticRating}%`);
  if (i.Status) facts.push(`status ${i.Status}`);
  if (i.ChildCount) facts.push(`${i.ChildCount} ${i.Type === "Series" ? "seasons" : "items"}`);
  if (facts.length) out.push(facts.join(" · "));
  if (i.Genres?.length) out.push(`Genres: ${i.Genres.join(", ")}`);
  if (i.Studios?.length) out.push(`Studios: ${i.Studios.map((s) => s.Name).join(", ")}`);
  const people = i.People || [];
  const by = (t) => people.filter((p) => p.Type === t).map((p) => p.Name);
  if (by("Director").length) out.push(`Director: ${by("Director").join(", ")}`);
  const cast = people.filter((p) => p.Type === "Actor").slice(0, 10).map((p) => (p.Role ? `${p.Name} (${p.Role})` : p.Name));
  if (cast.length) out.push(`Cast: ${cast.join(", ")}`);
  if (i.Overview) out.push("", i.Overview.replace(/<[^>]+>/g, "").trim(), "");
  const ud = i.UserData || {};
  out.push(
    `Watch state (${USER_NAME}): ${ud.Played ? "watched" : "not watched"}${ud.PlayCount ? `, played ${ud.PlayCount}×` : ""}` +
      `${ud.PlaybackPositionTicks > 0 ? `, resume at ${dur(ud.PlaybackPositionTicks)}` : ""}${ud.IsFavorite ? ", favorite ♥" : ""}` +
      `${ud.LastPlayedDate ? `, last played ${ud.LastPlayedDate.slice(0, 10)}` : ""}`,
  );
  const ms = i.MediaSources?.[0];
  if (ms) {
    const streams = ms.MediaStreams || [];
    const v = streams.find((s) => s.Type === "Video");
    if (v) out.push(`Video: ${[v.DisplayTitle || v.Codec, v.Width && `${v.Width}×${v.Height}`].filter(Boolean).join(" · ")}`);
    const aud = streams.filter((s) => s.Type === "Audio").map((s) => `#${s.Index} ${s.DisplayTitle || s.Language || s.Codec}`);
    if (aud.length) out.push(`Audio: ${aud.join("; ")}`);
    const subs = streams.filter((s) => s.Type === "Subtitle").map((s) => `#${s.Index} ${s.DisplayTitle || s.Language || s.Codec}`);
    if (subs.length) out.push(`Subtitles: ${subs.join("; ")}`);
    if (ms.Size) out.push(`File: ${ms.Path || i.Path || "?"} (${(ms.Size / 1e9).toFixed(2)} GB, ${ms.Container || "?"})`);
  } else if (i.Path) out.push(`Path: ${i.Path}`);
  if (i.ProviderIds) {
    const p = i.ProviderIds;
    const links = [p.Imdb && `IMDb ${p.Imdb}`, p.Tmdb && `TMDb ${p.Tmdb}`, p.Tvdb && `TVDB ${p.Tvdb}`].filter(Boolean);
    if (links.length) out.push(`External ids: ${links.join(", ")}`);
  }
  if (i.SeriesId && i.Type !== "Series") out.push(`Series id: ${i.SeriesId}`);
  const sid = await serverId().catch(() => "");
  out.push(`Open in Jellyfin: ${JELLYFIN_URL}/web/#/details?id=${i.Id}${sid ? `&serverId=${sid}` : ""}`);
  out.push(`Poster: ${JELLYFIN_URL}/Items/${i.Id}/Images/Primary?maxWidth=600`);
  return text(out.join("\n"));
}

async function listLibraries() {
  const userId = await ensureUser();
  const [views, folders] = await Promise.all([
    jf("GET", "/UserViews", { query: { userId } }).catch(() => null),
    jf("GET", "/Library/VirtualFolders").catch(() => []),
  ]);
  const items = views?.Items || [];
  const lines = [];
  for (const v of items) {
    const f = folders.find((x) => x.ItemId === v.Id);
    const count = await jf("GET", "/Items", { query: { userId, parentId: v.Id, recursive: true, limit: 0, includeItemTypes: countTypes(v.CollectionType), enableTotalRecordCount: true } })
      .then((r) => r.TotalRecordCount)
      .catch(() => null);
    lines.push(
      `- ${v.Name} [${v.CollectionType || "mixed"}${count != null ? `, ${count} ${countLabel(v.CollectionType)}` : ""}] id=${v.Id}` +
        (f?.Locations?.length ? `\n    folders: ${f.Locations.join(", ")}` : ""),
    );
  }
  return text(lines.length ? `Libraries:\n${lines.join("\n")}` : "No libraries visible to this user.");
}
const countTypes = (ct) => ({ movies: ["Movie"], tvshows: ["Series"], music: ["MusicAlbum"], books: ["Book", "AudioBook"], musicvideos: ["MusicVideo"], homevideos: ["Video", "Photo"] })[ct] || [];
const countLabel = (ct) => ({ movies: "movies", tvshows: "series", music: "albums", books: "books", musicvideos: "videos", homevideos: "items" })[ct] || "items";

async function latestAdded(a) {
  const userId = await ensureUser();
  const items = await jf("GET", "/Items/Latest", {
    query: { userId, includeItemTypes: a.types, parentId: a.library_id, limit: clamp(a.limit, 1, 100, 20), fields: LIST_FIELDS, enableUserData: true, enableImages: false, groupItems: true },
  });
  return listResult("Recently added", items);
}

async function continueWatching(a) {
  const userId = await ensureUser();
  const limit = clamp(a.limit, 1, 50, 15);
  const [resume, next] = await Promise.all([
    jf("GET", "/UserItems/Resume", { query: { userId, limit, mediaTypes: ["Video"], fields: LIST_FIELDS, enableUserData: true, enableImages: false } }),
    jf("GET", "/Shows/NextUp", { query: { userId, limit, fields: LIST_FIELDS, enableUserData: true, enableImages: false, enableResumable: false } }),
  ]);
  const parts = [];
  parts.push(resume.Items?.length ? `In progress:\n${resume.Items.map(itemLine).join("\n")}` : "In progress: nothing.");
  parts.push(next.Items?.length ? `Next up:\n${next.Items.map(itemLine).join("\n")}` : "Next up: nothing.");
  return text(parts.join("\n\n"));
}

async function listEpisodes(a) {
  const userId = await ensureUser();
  const r = await jf("GET", `/Shows/${encodeURIComponent(need(a.series_id, "series_id"))}/Episodes`, {
    query: { userId, season: a.season, fields: LIST_FIELDS, enableUserData: true, enableImages: false },
  });
  return listResult(a.season != null ? `Season ${a.season}` : "Episodes", r.Items, r.TotalRecordCount);
}

async function similarItems(a) {
  const userId = await ensureUser();
  const r = await jf("GET", `/Items/${encodeURIComponent(need(a.item_id, "item_id"))}/Similar`, {
    query: { userId, limit: clamp(a.limit, 1, 50, 12), fields: LIST_FIELDS },
  });
  return listResult("Similar", r.Items, r.TotalRecordCount);
}

async function setItemState(a) {
  const userId = await ensureUser();
  const itemId = encodeURIComponent(need(a.item_id, "item_id"));
  if (a.played === undefined && a.favorite === undefined) throw new Error("Pass played and/or favorite");
  const done = [];
  if (a.played !== undefined) {
    await jf(a.played ? "POST" : "DELETE", `/UserPlayedItems/${itemId}`, { query: { userId } });
    done.push(a.played ? "marked watched" : "marked unwatched");
  }
  if (a.favorite !== undefined) {
    await jf(a.favorite ? "POST" : "DELETE", `/UserFavoriteItems/${itemId}`, { query: { userId } });
    done.push(a.favorite ? "added to favorites" : "removed from favorites");
  }
  const i = await jf("GET", `/Items/${itemId}`, { query: { userId } }).catch(() => null);
  return text(`${i ? itemTitle(i) : a.item_id}: ${done.join(", ")} (user ${USER_NAME}).`);
}

// ---------------------------------------------------------------- playback

async function listSessions(a) {
  const secs = clamp(a.active_minutes, 1, 1440, 15) * 60;
  const sessions = (await jf("GET", "/Sessions", { query: { activeWithinSeconds: secs } })).filter((s) => s.DeviceId !== "jellyfin-mcp");
  if (!sessions.length) return text("No devices active in that window. Open the Jellyfin app on the TV or phone you want to use.");
  const lines = sessions.map((s) => {
    const who = `${s.UserName || "(no user)"} on ${s.DeviceName} — ${s.Client} ${s.ApplicationVersion || ""}`.trim();
    const ctl = s.SupportsRemoteControl ? "controllable" : "not controllable";
    let now = "idle";
    if (s.NowPlayingItem) {
      const ps = s.PlayState || {};
      const pos = ps.PositionTicks ? `${dur(ps.PositionTicks)} / ${dur(s.NowPlayingItem.RunTimeTicks)}` : "";
      const method = ps.PlayMethod ? (ps.PlayMethod === "Transcode" ? `transcoding${s.TranscodingInfo?.TranscodeReasons?.length ? ` (${s.TranscodingInfo.TranscodeReasons.join(", ")})` : ""}` : ps.PlayMethod) : "";
      now = `${ps.IsPaused ? "paused" : "playing"} ${itemTitle(s.NowPlayingItem)} ${pos}${method ? ` · ${method}` : ""} item_id=${s.NowPlayingItem.Id}`;
    }
    const last = s.LastActivityDate ? ` · last active ${new Date(s.LastActivityDate).toISOString().slice(11, 16)} UTC` : "";
    return `- ${who} [${ctl}]${last}\n    ${now}\n    session_id=${s.Id}`;
  });
  return text(`Sessions:\n${lines.join("\n")}`);
}

async function getSession(sid) {
  const all = await jf("GET", "/Sessions");
  const s = all.find((x) => x.Id === sid);
  if (!s) throw new Error("Session not found (it may have ended). Call list_sessions again.");
  return s;
}

async function playOnDevice(a) {
  const sid = need(a.session_id, "session_id");
  const s = await getSession(sid);
  if (!s.SupportsRemoteControl) throw new Error(`${s.DeviceName} (${s.Client}) can't be remote-controlled.`);
  const ids = need(a.item_ids?.length ? a.item_ids : null, "item_ids");
  await jf("POST", `/Sessions/${encodeURIComponent(sid)}/Playing`, {
    query: {
      playCommand: a.mode || "PlayNow",
      itemIds: ids,
      startPositionTicks: a.start_seconds != null ? Math.round(Number(a.start_seconds) * TICKS) : undefined,
    },
  });
  return text(`Sent ${a.mode || "PlayNow"} of ${ids.length} item(s) to ${s.DeviceName}. Use list_sessions to confirm it started.`);
}

async function controlPlayback(a) {
  const sid = need(a.session_id, "session_id");
  const cmd = need(a.command, "command");
  const s = await getSession(sid);
  if (cmd === "Seek" && a.seek_seconds == null) throw new Error("seek_seconds is required for Seek");
  await jf("POST", `/Sessions/${encodeURIComponent(sid)}/Playing/${encodeURIComponent(cmd)}`, {
    query: { seekPositionTicks: cmd === "Seek" ? Math.round(Number(a.seek_seconds) * TICKS) : undefined },
  });
  return text(`${cmd} sent to ${s.DeviceName}${s.NowPlayingItem ? ` (${itemTitle(s.NowPlayingItem)})` : ""}.`);
}

async function sendMessage(a) {
  const sid = need(a.session_id, "session_id");
  const s = await getSession(sid);
  await jf("POST", `/Sessions/${encodeURIComponent(sid)}/Message`, {
    body: { Header: a.header || "Message", Text: need(a.text, "text"), TimeoutMs: clamp(a.seconds, 1, 120, 8) * 1000 },
  });
  return text(`Message shown on ${s.DeviceName}.`);
}

// ---------------------------------------------------------------- admin

async function serverStatus() {
  const userId = await ensureUser();
  const day = new Date(Date.now() - 86_400_000).toISOString();
  const [info, counts, sessions, tasks, log] = await Promise.all([
    jf("GET", "/System/Info"),
    jf("GET", "/Items/Counts", { query: { userId } }).catch(() => null),
    jf("GET", "/Sessions", { query: { activeWithinSeconds: 900 } }).catch(() => []),
    jf("GET", "/ScheduledTasks", { query: { isHidden: false } }).catch(() => []),
    jf("GET", "/System/ActivityLog/Entries", { query: { minDate: day, limit: 200 } }).catch(() => null),
  ]);
  const out = [`# ${info.ServerName} — Jellyfin ${info.Version}`];
  const os = [info.OperatingSystemDisplayName || info.OperatingSystem, info.SystemArchitecture, info.PackageName && `package ${info.PackageName}`].filter(Boolean);
  if (os.length) out.push(`Platform: ${os.join(" · ")}`);
  if (info.HasPendingRestart) out.push("⚠ Restart pending (an update or plugin change needs a restart).");
  if (info.HasUpdateAvailable) out.push("⚠ Update available.");
  if (counts) {
    const c = [["Movies", counts.MovieCount], ["Series", counts.SeriesCount], ["Episodes", counts.EpisodeCount], ["Albums", counts.AlbumCount], ["Songs", counts.SongCount], ["Books", counts.BookCount], ["Box sets", counts.BoxSetCount]]
      .filter(([, n]) => n)
      .map(([k, n]) => `${k} ${n}`);
    if (c.length) out.push(`Library: ${c.join(" · ")}`);
  }
  const playing = sessions.filter((s) => s.NowPlayingItem && s.DeviceId !== "jellyfin-mcp");
  const tc = playing.filter((s) => s.PlayState?.PlayMethod === "Transcode").length;
  out.push(`Streams now: ${playing.length}${tc ? ` (${tc} transcoding)` : ""} · devices active in 15 min: ${sessions.filter((s) => s.DeviceId !== "jellyfin-mcp").length}`);
  const running = tasks.filter((t) => t.State === "Running");
  if (running.length) out.push(`Running tasks: ${running.map((t) => `${t.Name} ${Math.round(t.CurrentProgressPercentage || 0)}%`).join(", ")}`);
  const failed = tasks.filter((t) => t.LastExecutionResult && t.LastExecutionResult.Status !== "Completed" && t.LastExecutionResult.Status !== "Cancelled");
  if (failed.length) out.push(`Tasks whose last run failed: ${failed.map((t) => `${t.Name} (${t.LastExecutionResult.Status})`).join(", ")}`);
  const warn = (log?.Items || []).filter((e) => e.Severity && !["Information", "Trace", "Debug"].includes(e.Severity));
  out.push(warn.length ? `Warnings/errors in the last 24 h (${warn.length}):\n${warn.slice(0, 10).map(logLine).join("\n")}` : "No warnings or errors in the activity log in the last 24 h.");
  return text(out.join("\n"));
}

const logLine = (e) => `- ${e.Date?.slice(0, 16).replace("T", " ")} UTC [${e.Severity}] ${e.Name}${e.ShortOverview ? ` — ${e.ShortOverview}` : ""}`;

async function scanLibrary(a) {
  if (!a.item_id) {
    await jf("POST", "/Library/Refresh");
    return text("Library scan started for all libraries. Check progress with scheduled_tasks or server_status.");
  }
  const full = !!a.replace_metadata;
  await jf("POST", `/Items/${encodeURIComponent(a.item_id)}/Refresh`, {
    query: {
      metadataRefreshMode: "FullRefresh",
      imageRefreshMode: "FullRefresh",
      replaceAllMetadata: full,
      replaceAllImages: full,
    },
  });
  return text(`Metadata refresh queued for ${a.item_id}${full ? " (replacing all metadata and images)" : ""}.`);
}

async function scheduledTasks(a) {
  const tasks = await jf("GET", "/ScheduledTasks", { query: { isHidden: false } });
  const action = a.action || "list";
  if (action === "list") {
    const lines = tasks
      .sort((x, y) => (x.Category || "").localeCompare(y.Category || "") || x.Name.localeCompare(y.Name))
      .map((t) => {
        const r = t.LastExecutionResult;
        const last = r ? `last ${r.Status} ${String(r.EndTimeUtc || "").slice(0, 16).replace("T", " ")} UTC` : "never run";
        const state = t.State === "Running" ? `RUNNING ${Math.round(t.CurrentProgressPercentage || 0)}%` : t.State;
        return `- [${t.Category}] ${t.Name} — ${state}, ${last} · key=${t.Key} id=${t.Id}`;
      });
    return text(`Scheduled tasks:\n${lines.join("\n")}`);
  }
  const q = String(need(a.task, "task")).toLowerCase();
  const t = tasks.find((x) => x.Id === a.task || x.Key?.toLowerCase() === q || x.Name.toLowerCase() === q) || tasks.find((x) => x.Name.toLowerCase().includes(q));
  if (!t) throw new Error(`No task matches "${a.task}". Use action list.`);
  await jf(action === "run" ? "POST" : "DELETE", `/ScheduledTasks/Running/${encodeURIComponent(t.Id)}`);
  return text(`${action === "run" ? "Started" : "Stopped"}: ${t.Name}.`);
}

async function activityLog(a) {
  const limit = clamp(a.limit, 1, 100, 25);
  const minDate = a.hours ? new Date(Date.now() - Number(a.hours) * 3_600_000).toISOString() : undefined;
  const r = await jf("GET", "/System/ActivityLog/Entries", { query: { limit: a.only_warnings ? 500 : limit, minDate } });
  let items = r.Items || [];
  if (a.only_warnings) items = items.filter((e) => e.Severity && !["Information", "Trace", "Debug"].includes(e.Severity)).slice(0, limit);
  if (!items.length) return text("No matching activity.");
  return text(`Activity (newest first, times in UTC):\n${items.map(logLine).join("\n")}`);
}

async function manageUsers(a) {
  const action = a.action || "list";
  const users = await jf("GET", "/Users");
  if (action === "list") {
    const lines = users.map((u) => {
      const tags = [u.Policy?.IsAdministrator && "admin", u.Policy?.IsDisabled && "DISABLED", !u.HasPassword && "no password"].filter(Boolean);
      const last = u.LastActivityDate ? `last active ${u.LastActivityDate.slice(0, 10)}` : "never active";
      return `- ${u.Name}${tags.length ? ` [${tags.join(", ")}]` : ""} — ${last} · id=${u.Id}`;
    });
    return text(`Users:\n${lines.join("\n")}`);
  }
  const name = need(a.name, "name");
  if (action === "create") {
    if (users.some((u) => u.Name.toLowerCase() === name.toLowerCase())) throw new Error(`User "${name}" already exists`);
    const u = await jf("POST", "/Users/New", { body: { Name: name, Password: a.password || "" } });
    return text(`Created user ${u.Name} (id=${u.Id})${a.password ? "" : " with no password — set one in Jellyfin → Dashboard → Users"}. Library access follows Jellyfin's defaults (all libraries).`);
  }
  const u = users.find((x) => x.Name.toLowerCase() === name.toLowerCase() || x.Id === name);
  if (!u) throw new Error(`No user named "${name}"`);
  const disable = action === "disable";
  if (disable && u.Id === (await ensureUser())) throw new Error(`Refusing to disable ${u.Name}: this connector acts as that user.`);
  if (disable && u.Policy?.IsAdministrator && users.filter((x) => x.Policy?.IsAdministrator && !x.Policy?.IsDisabled).length <= 1) {
    throw new Error(`Refusing to disable ${u.Name}: it's the only active administrator.`);
  }
  await jf("POST", `/Users/${encodeURIComponent(u.Id)}/Policy`, { body: { ...u.Policy, IsDisabled: disable } });
  return text(`${u.Name} is now ${disable ? "disabled" : "enabled"}.`);
}

// ---------------------------------------------------------------- OAuth store

const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");
const rand = (n = 32) => crypto.randomBytes(n).toString("base64url");
let db = { clients: {}, access: {}, refresh: {} };
const codes = new Map(); // short-lived, memory only
const failures = []; // timestamps of failed logins

async function loadDb() {
  try {
    db = { clients: {}, access: {}, refresh: {}, ...JSON.parse(await fsp.readFile(OAUTH_DB, "utf8")) };
  } catch {}
}
let saving = Promise.resolve();
function saveDb() {
  const now = Date.now();
  for (const t of ["access", "refresh"]) for (const [k, v] of Object.entries(db[t])) if (v.exp < now) delete db[t][k];
  const snapshot = JSON.stringify(db);
  saving = saving.then(async () => {
    await fsp.writeFile(OAUTH_DB + ".tmp", snapshot, { mode: 0o600 });
    await fsp.rename(OAUTH_DB + ".tmp", OAUTH_DB);
  });
  return saving;
}

function redirectAllowed(uri) {
  if (ALLOWED_REDIRECTS.includes(uri)) return true;
  try {
    const u = new URL(uri); // loopback redirects (Claude Desktop / Claude Code)
    return u.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
  } catch {
    return false;
  }
}

function issueTokens(client_id, scope) {
  const access = rand();
  const refresh = rand();
  const now = Date.now();
  db.access[sha(access)] = { client_id, scope, exp: now + ACCESS_TTL };
  db.refresh[sha(refresh)] = { client_id, scope, exp: now + REFRESH_TTL };
  return { access_token: access, token_type: "Bearer", expires_in: ACCESS_TTL / 1000, refresh_token: refresh, scope };
}

function bearerOk(req) {
  const m = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || "");
  if (!m) return false;
  const t = db.access[sha(m[1].trim())];
  return !!t && t.exp > Date.now() && !!db.clients[t.client_id];
}

function clientAuth(req, form) {
  let id = form.get("client_id");
  let secret = form.get("client_secret");
  const basic = /^Basic\s+(.+)$/i.exec(req.headers.authorization || "");
  if (basic) {
    const [u, p] = Buffer.from(basic[1], "base64").toString().split(":");
    id = decodeURIComponent(u || "");
    secret = decodeURIComponent(p || "");
  }
  const c = id && db.clients[id];
  if (!c) return null;
  if (c.secret_hash) {
    if (!secret || sha(secret) !== c.secret_hash) return null;
  }
  return { id, ...c };
}

const asMeta = () => ({
  issuer: PUBLIC_URL,
  authorization_endpoint: `${PUBLIC_URL}/authorize`,
  token_endpoint: `${PUBLIC_URL}/token`,
  registration_endpoint: `${PUBLIC_URL}/register`,
  response_types_supported: ["code"],
  grant_types_supported: ["authorization_code", "refresh_token"],
  code_challenge_methods_supported: ["S256"],
  token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
  scopes_supported: ["mcp"],
});
const prMeta = () => ({
  resource: MCP_URL,
  authorization_servers: [PUBLIC_URL],
  bearer_methods_supported: ["header"],
  scopes_supported: ["mcp"],
  resource_name: "Jellyfin",
});

// ---------------------------------------------------------------- OAuth endpoints

async function handleRegister(req, res) {
  let body;
  try {
    body = JSON.parse(await readBody(req, 64 * 1024));
  } catch {
    return send(res, 400, { error: "invalid_client_metadata", error_description: "JSON body required" }, CORS);
  }
  const uris = Array.isArray(body.redirect_uris) ? body.redirect_uris : [];
  if (!uris.length || !uris.every(redirectAllowed)) {
    return send(res, 400, { error: "invalid_redirect_uri", error_description: "redirect_uri not allowed" }, CORS);
  }
  const method = ["client_secret_post", "client_secret_basic"].includes(body.token_endpoint_auth_method)
    ? body.token_endpoint_auth_method
    : "none";
  const client_id = rand(16);
  const secret = method === "none" ? null : rand();
  const ids = Object.keys(db.clients); // keep the store small
  if (ids.length >= 50) delete db.clients[ids.sort((a, b) => db.clients[a].created - db.clients[b].created)[0]];
  db.clients[client_id] = {
    name: String(body.client_name || "client").slice(0, 100),
    redirect_uris: uris,
    method,
    secret_hash: secret ? sha(secret) : null,
    created: Date.now(),
  };
  await saveDb();
  console.log(`registered OAuth client ${client_id} (${db.clients[client_id].name})`);
  send(
    res,
    201,
    {
      client_id,
      ...(secret ? { client_secret: secret, client_secret_expires_at: 0 } : {}),
      client_id_issued_at: Math.floor(Date.now() / 1000),
      client_name: db.clients[client_id].name,
      redirect_uris: uris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: method,
    },
    CORS,
  );
}

function validateAuthorize(q) {
  const c = db.clients[q.get("client_id")];
  if (!c) return "Unknown client. Remove the connector in Claude and add it again.";
  if (!c.redirect_uris.includes(q.get("redirect_uri"))) return "redirect_uri does not match the registered client.";
  if (q.get("response_type") !== "code") return "response_type must be code.";
  if (!q.get("code_challenge") || q.get("code_challenge_method") !== "S256") return "PKCE (S256) is required.";
  return null;
}

function redirectWith(res, uri, params) {
  const u = new URL(uri);
  for (const [k, v] of Object.entries(params)) if (v != null) u.searchParams.set(k, v);
  res.writeHead(302, { location: u.toString(), "cache-control": "no-store" });
  res.end();
}

async function handleAuthorize(req, res, url) {
  const isPost = req.method === "POST";
  const q = isPost ? new URLSearchParams(await readBody(req, 16 * 1024)) : url.searchParams;
  const err = validateAuthorize(q);
  if (err) return send(res, 400, page("Can't connect", `<p>${esc(err)}</p>`), { "content-type": "text/html; charset=utf-8" });

  const client = db.clients[q.get("client_id")];
  if (!isPost) return send(res, 200, loginPage(q, client), HTML);

  if (q.get("action") === "deny") {
    return redirectWith(res, q.get("redirect_uri"), { error: "access_denied", state: q.get("state"), iss: PUBLIC_URL });
  }

  const now = Date.now();
  while (failures.length && failures[0] < now - 15 * 60_000) failures.shift();
  if (failures.length >= 10) return send(res, 429, page("Too many attempts", "<p>Try again in 15 minutes.</p>"), HTML);

  if (!verifyPassword(q.get("password") || "", ADMIN_PASSWORD_HASH)) {
    failures.push(now);
    console.warn(`failed login from ${req.headers["cf-connecting-ip"] || req.socket.remoteAddress}`);
    return send(res, 401, loginPage(q, client, "Wrong password."), HTML);
  }

  const code = rand();
  codes.set(sha(code), {
    client_id: q.get("client_id"),
    redirect_uri: q.get("redirect_uri"),
    challenge: q.get("code_challenge"),
    scope: q.get("scope") || "mcp",
    exp: now + 5 * 60_000,
  });
  console.log(`authorized client ${q.get("client_id")}`);
  redirectWith(res, q.get("redirect_uri"), { code, state: q.get("state"), iss: PUBLIC_URL });
}

async function handleToken(req, res) {
  const raw = await readBody(req, 64 * 1024);
  const form = (req.headers["content-type"] || "").includes("application/json")
    ? new URLSearchParams(Object.entries(JSON.parse(raw || "{}")))
    : new URLSearchParams(raw);
  const fail = (status, error, desc) => send(res, status, { error, error_description: desc }, { ...CORS, "cache-control": "no-store" });

  const client = clientAuth(req, form);
  if (!client) return fail(401, "invalid_client", "Unknown client or bad credentials");

  const grant = form.get("grant_type");
  if (grant === "authorization_code") {
    const key = sha(form.get("code") || "");
    const c = codes.get(key);
    codes.delete(key); // single use
    if (!c || c.exp < Date.now() || c.client_id !== client.id) return fail(400, "invalid_grant", "Invalid or expired code");
    if (form.get("redirect_uri") && form.get("redirect_uri") !== c.redirect_uri) return fail(400, "invalid_grant", "redirect_uri mismatch");
    const verifier = form.get("code_verifier") || "";
    if (crypto.createHash("sha256").update(verifier).digest("base64url") !== c.challenge) {
      return fail(400, "invalid_grant", "PKCE verification failed");
    }
    const tokens = issueTokens(client.id, c.scope);
    await saveDb();
    return send(res, 200, tokens, { ...CORS, "cache-control": "no-store" });
  }

  if (grant === "refresh_token") {
    const key = sha(form.get("refresh_token") || "");
    const r = db.refresh[key];
    if (!r || r.exp < Date.now() || r.client_id !== client.id) return fail(400, "invalid_grant", "Invalid refresh token");
    delete db.refresh[key]; // rotation
    const tokens = issueTokens(client.id, r.scope);
    await saveDb();
    return send(res, 200, tokens, { ...CORS, "cache-control": "no-store" });
  }

  return fail(400, "unsupported_grant_type", "Use authorization_code or refresh_token");
}

// ---------------------------------------------------------------- HTML

const HTML = { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-frame-options": "DENY" };
const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-headers": "authorization, content-type, mcp-protocol-version",
  "access-control-allow-methods": "GET, POST, OPTIONS",
};
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

function page(title, inner) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}</title><style>
body{font:16px/1.5 system-ui,sans-serif;background:#f4f4f5;color:#18181b;display:grid;place-items:center;min-height:100vh;margin:0}
main{background:#fff;padding:32px;border-radius:14px;box-shadow:0 2px 20px #0001;width:min(380px,90vw)}
h1{font-size:20px;margin:0 0 8px}p{color:#52525b;margin:0 0 16px}
input{width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #d4d4d8;border-radius:8px;font-size:16px;margin-bottom:12px}
.row{display:flex;gap:8px}button{flex:1;padding:10px;border-radius:8px;border:0;font-size:15px;cursor:pointer}
.ok{background:#2563eb;color:#fff}.no{background:#e4e4e7}.err{color:#dc2626}
</style></head><body><main>${inner}</main></body></html>`;
}

function loginPage(q, client, error) {
  const hidden = ["client_id", "redirect_uri", "response_type", "code_challenge", "code_challenge_method", "state", "scope", "resource"]
    .map((k) => (q.get(k) != null ? `<input type="hidden" name="${k}" value="${esc(q.get(k))}">` : ""))
    .join("");
  const host = (() => {
    try {
      return new URL(q.get("redirect_uri")).host;
    } catch {
      return "?";
    }
  })();
  return page(
    "Connect to Jellyfin",
    `<h1>Allow access?</h1>
<p><b>${esc(client.name)}</b> (${esc(host)}) wants to browse, play and manage your Jellyfin server.</p>
${error ? `<p class="err">${esc(error)}</p>` : ""}
<form method="post" action="/authorize">${hidden}
<input type="password" name="password" placeholder="Admin password" autocomplete="current-password" autofocus>
<div class="row"><button class="no" name="action" value="deny">Deny</button><button class="ok" name="action" value="allow">Allow</button></div>
</form>`,
  );
}


// ---------------------------------------------------------------- MCP / HTTP

async function handleRpc(msg) {
  const { id, method, params } = msg || {};
  if (id === undefined || id === null) return null;
  try {
    let result;
    switch (method) {
      case "initialize": {
        const asked = params?.protocolVersion;
        result = {
          protocolVersion: PROTOCOLS.includes(asked) ? asked : PROTOCOLS[0],
          capabilities: { tools: { listChanged: false } },
          serverInfo: SERVER_INFO,
          instructions: INSTRUCTIONS,
        };
        break;
      }
      case "ping":
        result = {};
        break;
      case "tools/list":
        result = { tools: TOOLS };
        break;
      case "tools/call":
        try {
          result = await callTool(params?.name, params?.arguments || {});
        } catch (e) {
          if (e.rpc) throw e;
          result = toolError(`Error: ${e.message}`);
        }
        break;
      default:
        throw rpcError(-32601, `Method not found: ${method}`);
    }
    return { jsonrpc: "2.0", id, result };
  } catch (e) {
    return { jsonrpc: "2.0", id, error: e.rpc || { code: -32603, message: e.message } };
  }
}


// Revision 2026-07-28 ("modern"): stateless, every request carries its version and capabilities in _meta,
// mirrored in HTTP headers. Returns { status, body } (body null for notifications).
const CACHE = { ttlMs: 300_000, cacheScope: "public" };
const decodeHeader = (v) => {
  const m = /^=\?base64\?(.*)\?=$/.exec(v || "");
  return m ? Buffer.from(m[1], "base64").toString("utf8") : v;
};

async function handleModern(msg, req) {
  const { id, method, params } = msg || {};
  const meta = params?._meta || {};
  const fail = (status, code, message, data) => ({
    status,
    body: { jsonrpc: "2.0", id: id ?? null, error: { code, message, ...(data ? { data } : {}) } },
  });
  if (id === undefined || id === null) return { status: 202, body: null }; // notifications: nothing to do

  const version = meta[K.version];
  if (!MODERN.includes(version)) {
    return fail(400, -32022, "Unsupported protocol version", { supported: [...MODERN, ...PROTOCOLS], requested: version });
  }
  if (!meta[K.caps] || typeof meta[K.caps] !== "object") {
    return fail(400, -32602, `Missing ${K.caps} in params._meta`);
  }
  const h = req.headers;
  if (h["mcp-protocol-version"] !== version) return fail(400, -32020, "Header mismatch: MCP-Protocol-Version");
  if (h["mcp-method"] !== method) return fail(400, -32020, "Header mismatch: Mcp-Method");
  const nameSource = { "tools/call": params?.name, "resources/read": params?.uri, "prompts/get": params?.name }[method];
  if (nameSource !== undefined && decodeHeader(h["mcp-name"]) !== nameSource) {
    return fail(400, -32020, "Header mismatch: Mcp-Name");
  }

  const ok = (result) => ({
    status: 200,
    body: { jsonrpc: "2.0", id, result: { resultType: "complete", ...result, _meta: { [K.serverInfo]: SERVER_INFO } } },
  });
  try {
    switch (method) {
      case "server/discover":
        return ok({
          supportedVersions: [...MODERN, ...PROTOCOLS],
          capabilities: { tools: {} },
          instructions: INSTRUCTIONS,
          ...CACHE,
        });
      case "tools/list":
        return ok({ tools: TOOLS, ...CACHE });
      case "tools/call":
        try {
          return ok(await callTool(params?.name, params?.arguments || {}));
        } catch (e) {
          if (e.rpc) return fail(400, e.rpc.code, e.rpc.message);
          return ok(toolError(`Error: ${e.message}`));
        }
      default:
        return fail(404, -32601, `Method not found: ${method}`);
    }
  } catch (e) {
    console.error(e);
    return fail(500, -32603, "Internal error");
  }
}

function send(res, status, body, headers = {}) {
  const isJson = body !== undefined && typeof body !== "string";
  res.writeHead(status, { ...(isJson ? { "content-type": "application/json" } : {}), ...headers });
  res.end(isJson ? JSON.stringify(body) : body);
}

async function readBody(req, limit = 25 * 1024 * 1024) {
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > limit) throw new Error("too large");
    chunks.push(c);
  }
  return Buffer.concat(chunks).toString("utf8");
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://x");
    const p = url.pathname.replace(/\/+$/, "") || "/";

    if (req.method === "OPTIONS") return send(res, 204, "", { ...CORS, "access-control-max-age": "86400" });
    if (p === "/healthz") return send(res, 200, "ok");

    // discovery (with and without the /mcp suffix, as clients differ)
    if (p === "/.well-known/oauth-protected-resource" || p === "/.well-known/oauth-protected-resource/mcp") {
      return send(res, 200, prMeta(), CORS);
    }
    if (
      p === "/.well-known/oauth-authorization-server" ||
      p === "/.well-known/oauth-authorization-server/mcp" ||
      p === "/.well-known/openid-configuration" ||
      p === "/mcp/.well-known/oauth-authorization-server"
    ) {
      return send(res, 200, asMeta(), CORS);
    }
    if (p === "/register" && req.method === "POST") return handleRegister(req, res);
    if (p === "/authorize" && (req.method === "GET" || req.method === "POST")) return handleAuthorize(req, res, url);
    if (p === "/token" && req.method === "POST") return handleToken(req, res);

    if (p === "/mcp") {
      if (!bearerOk(req)) {
        return send(res, 401, { error: "invalid_token" }, {
          ...CORS,
          "www-authenticate": `Bearer resource_metadata="${PUBLIC_URL}/.well-known/oauth-protected-resource", scope="mcp"`,
        });
      }
      if (req.method === "GET") return send(res, 405, "Method Not Allowed", { allow: "POST" });
      if (req.method === "DELETE") return send(res, 204, "");
      if (req.method !== "POST") return send(res, 405, "Method Not Allowed");

      let payload;
      try {
        payload = JSON.parse(await readBody(req));
      } catch {
        return send(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
      }
      // Modern (2026-07-28) requests carry the protocol version in _meta and the MCP-Protocol-Version header.
      const hv = req.headers["mcp-protocol-version"];
      if (!Array.isArray(payload) && payload?.method !== "initialize" && (payload?.params?._meta?.[K.version] || hv >= "2026-07-28")) {
        const { status, body } = await handleModern(payload, req);
        return body ? send(res, status, body) : send(res, status, "");
      }
      const batch = Array.isArray(payload);
      const replies = (await Promise.all((batch ? payload : [payload]).map(handleRpc))).filter(Boolean);
      if (!replies.length) return send(res, 202, "");
      return send(res, 200, batch ? replies : replies[0]);
    }

    send(res, 404, "Not found");
  } catch (e) {
    console.error(e);
    if (!res.headersSent) send(res, 500, "Internal error");
  }
});

// ---------------------------------------------------------------- startup

await fsp.mkdir(DATA, { recursive: true });
await loadDb();
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of codes) if (v.exp < now) codes.delete(k);
}, 60_000).unref();

server.requestTimeout = 2 * 60_000;
server.listen(PORT, async () => {
  console.log(`jellyfin-mcp on :${PORT} — ${MCP_URL} → ${JELLYFIN_URL}`);
  try {
    await ensureUser();
    console.log(`connected to Jellyfin as ${USER_NAME}`);
  } catch (e) {
    console.error(`warning: can't reach Jellyfin yet: ${e.message}`);
  }
});
