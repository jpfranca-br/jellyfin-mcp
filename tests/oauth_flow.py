import base64, hashlib, json, re, secrets, sys, time, urllib.parse, urllib.request, urllib.error

B = "http://localhost:8098"
M = "http://localhost:9556"
EXPECTED_TOOLS = ["search_library", "get_item", "list_libraries", "latest_added", "continue_watching", "list_episodes", "similar_items", "set_item_state", "list_sessions", "play_on_device", "control_playback", "send_message", "server_status", "scan_library", "scheduled_tasks", "activity_log", "manage_users"]
CB = "https://claude.ai/api/mcp/auth_callback"

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
op = urllib.request.build_opener(NoRedirect)

def req(method, path, data=None, headers=None, form=False):
    h = dict(headers or {})
    body = None
    if data is not None:
        if form:
            body = urllib.parse.urlencode(data).encode(); h["content-type"] = "application/x-www-form-urlencoded"
        else:
            body = json.dumps(data).encode(); h["content-type"] = "application/json"
    r = urllib.request.Request(B + path, data=body, headers=h, method=method)
    try:
        resp = op.open(r); return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode()

def check(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name, extra);
    if not cond: sys.exit(1)

# 1. unauthenticated MCP -> 401 with resource_metadata
s, h, _ = req("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
check("401 without token", s == 401 and "resource_metadata" in h.get("www-authenticate", h.get("WWW-Authenticate", "")))

# 2. discovery
s, _, b = req("GET", "/.well-known/oauth-protected-resource"); prm = json.loads(b)
check("PRM", s == 200 and prm["resource"].endswith("/mcp"))
s, _, b = req("GET", "/.well-known/oauth-authorization-server"); asm = json.loads(b)
check("AS metadata", s == 200 and "S256" in asm["code_challenge_methods_supported"])

# 3. DCR: bad redirect rejected, good accepted
s, _, _ = req("POST", "/register", {"redirect_uris": ["https://evil.com/cb"]})
check("DCR rejects foreign redirect", s == 400)
s, _, b = req("POST", "/register", {"redirect_uris": [CB], "client_name": "Claude", "token_endpoint_auth_method": "client_secret_post"})
reg = json.loads(b); cid, csec = reg["client_id"], reg.get("client_secret")
check("DCR ok", s == 201 and csec)

# 4. authorize page
ver = secrets.token_urlsafe(48)
chal = base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).rstrip(b"=").decode()
q = {"response_type": "code", "client_id": cid, "redirect_uri": CB, "code_challenge": chal,
     "code_challenge_method": "S256", "state": "xyz", "scope": "mcp", "resource": B + "/mcp"}
s, _, b = req("GET", "/authorize?" + urllib.parse.urlencode(q))
check("login page", s == 200 and "Admin password" in b)
s, _, b = req("GET", "/authorize?" + urllib.parse.urlencode({**q, "redirect_uri": "https://evil.com/cb"}))
check("authorize rejects mismatched redirect", s == 400)

s, _, b = req("POST", "/authorize", {**q, "password": "wrong", "action": "allow"}, form=True)
check("wrong password", s == 401 and "Wrong password" in b)
s, _, b = req("POST", "/authorize", {**q, "password": "x", "action": "deny"}, form=True)
check("deny redirects with error", s == 302)

s, h, _ = req("POST", "/authorize", {**q, "password": "correct horse battery", "action": "allow"}, form=True)
loc = h.get("Location") or h.get("location")
qs = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
check("allow -> code", s == 302 and loc.startswith(CB) and qs["state"] == ["xyz"])
code = qs["code"][0]

# 5. token: bad verifier fails, good works, code single-use
tok = {"grant_type": "authorization_code", "code": code, "redirect_uri": CB, "client_id": cid, "client_secret": csec, "code_verifier": "nope"}
s, _, _ = req("POST", "/token", tok, form=True)
check("bad PKCE rejected (code burned)", s == 400)
# need a fresh code
s, h, _ = req("POST", "/authorize", {**q, "password": "correct horse battery", "action": "allow"}, form=True)
code = urllib.parse.parse_qs(urllib.parse.urlparse(h.get("Location") or h.get("location")).query)["code"][0]
s, _, b = req("POST", "/token", {**tok, "code": code, "code_verifier": ver}, form=True)
t = json.loads(b); check("token issued", s == 200 and t["access_token"] and t["refresh_token"])
s, _, _ = req("POST", "/token", {**tok, "code": code, "code_verifier": ver}, form=True)
check("code is single-use", s == 400)
s, _, _ = req("POST", "/token", {**tok, "code": code, "client_secret": "bad", "code_verifier": ver}, form=True)
check("bad client secret rejected", s == 401)

# 6. refresh (rotation)
s, _, b = req("POST", "/token", {"grant_type": "refresh_token", "refresh_token": t["refresh_token"], "client_id": cid, "client_secret": csec}, form=True)
t2 = json.loads(b); check("refresh works", s == 200 and t2["access_token"] != t["access_token"])
s, _, _ = req("POST", "/token", {"grant_type": "refresh_token", "refresh_token": t["refresh_token"], "client_id": cid, "client_secret": csec}, form=True)
check("old refresh token revoked", s == 400)

H = {"authorization": "Bearer " + t2["access_token"]}
def rpc(method, params=None, i=1):
    s, _, b = req("POST", "/mcp", {"jsonrpc": "2.0", "id": i, "method": method, "params": params or {}}, H)
    return s, json.loads(b) if b else None

s, r = rpc("initialize", {"protocolVersion": "2025-06-18"}); check("initialize with bearer", s == 200 and r["result"]["serverInfo"]["name"] == "jellyfin")
s, r = rpc("tools/list"); names = [x["name"] for x in r["result"]["tools"]]
check("tools", names == EXPECTED_TOOLS, str(names))

# 7. tools against the mock Jellyfin
def call(name, args=None):
    s, r = rpc("tools/call", {"name": name, "arguments": args or {}})
    assert s == 200, (s, r)
    return r["result"]["content"][0]["text"], r["result"].get("isError") is True
def calls():
    return json.loads(urllib.request.urlopen(M + "/__calls").read())
def last(method, path):
    return [c for c in calls() if c["method"] == method and c["path"] == path][-1]

t_, e = call("search_library", {"query": "arr", "types": ["Movie"], "played": False, "limit": 5})
check("search_library", not e and "Arrival (2016)" in t_ and "id=m1" in t_ and "showing 2 of 57" in t_ and "resume at 20m00s (17%)" in t_ and "♥" in t_, t_)
c = last("GET", "/Items")
check("search_library query params", c["query"]["searchTerm"] == "arr" and c["query"]["includeItemTypes"] == "Movie" and c["query"]["filters"] == "IsUnplayed" and c["query"]["userId"] == "u-admin" and c["query"]["recursive"] == "true", json.dumps(c))
call("search_library", {})
c = last("GET", "/Items")
check("browse defaults to movies+series sorted by name", c["query"]["includeItemTypes"] == "Movie,Series" and c["query"]["sortBy"] == "SortName", json.dumps(c))

t_, e = call("get_item", {"item_id": "m1"})
check("get_item", not e and "Denis Villeneuve" in t_ and "Amy Adams (Louise)" in t_ and "Linguist meets aliens." in t_ and "<p>" not in t_
      and "#2 Português" in t_ and "4.50 GB" in t_ and "serverId=srv1" in t_ and "favorite ♥" in t_, t_)
t_, e = call("get_item", {"item_id": "missing"})
check("get_item error surfaces Jellyfin message", e and "404" in t_ and "Item not found" in t_, t_)
t_, e = call("list_libraries")
check("list_libraries", not e and "Movies [movies, 42 movies] id=lib-movies" in t_ and "/media/movies" in t_ and "Shows [tvshows" in t_, t_)
t_, e = call("latest_added", {"limit": 5})
check("latest_added", not e and t_.startswith("Recently added") and "Severance" in t_ and "- South Park S29E06 [Episode" in t_ and 'Odd Show "Extras"' in t_ and "?" not in t_, t_)
t_, e = call("continue_watching")
check("continue_watching", not e and "In progress:" in t_ and "Arrival" in t_ and 'Severance S01E02 "Half Loop"' in t_, t_)
t_, e = call("list_episodes", {"series_id": "s1", "season": 1})
check("list_episodes", not e and 'S01E01 "Good News About Hell"' in t_ and "watched" in t_ and last("GET", "/Shows/s1/Episodes")["query"]["season"] == "1", t_)
t_, e = call("similar_items", {"item_id": "m1"})
check("similar_items", not e and "Severance" in t_)
t_, e = call("set_item_state", {"item_id": "m1", "played": True, "favorite": False})
check("set_item_state", not e and "marked watched" in t_ and "removed from favorites" in t_ and last("POST", "/UserPlayedItems/m1") and last("DELETE", "/UserFavoriteItems/m1"), t_)
t_, e = call("set_item_state", {"item_id": "m1"})
check("set_item_state needs something to change", e)

t_, e = call("list_sessions")
check("list_sessions", not e and "Living room TV" in t_ and "[controllable]" in t_ and "transcoding (AudioCodecNotSupported)" in t_ and "session_id=sess-tv" in t_ and "[not controllable]" in t_, t_)
t_, e = call("play_on_device", {"session_id": "sess-tv", "item_ids": ["m1"], "start_seconds": 90})
c = last("POST", "/Sessions/sess-tv/Playing")
check("play_on_device", not e and c["query"]["playCommand"] == "PlayNow" and c["query"]["itemIds"] == "m1" and c["query"]["startPositionTicks"] == "900000000", json.dumps(c))
t_, e = call("play_on_device", {"session_id": "sess-web", "item_ids": ["m1"]})
check("play_on_device refuses non-controllable", e and "can't be remote-controlled" in t_, t_)
t_, e = call("control_playback", {"session_id": "sess-tv", "command": "Seek", "seek_seconds": 60})
check("control_playback seek", not e and last("POST", "/Sessions/sess-tv/Playing/Seek")["query"]["seekPositionTicks"] == "600000000", t_)
t_, e = call("control_playback", {"session_id": "sess-tv", "command": "Seek"})
check("seek needs seek_seconds", e)
t_, e = call("control_playback", {"session_id": "gone", "command": "Pause"})
check("unknown session", e and "list_sessions" in t_)
t_, e = call("send_message", {"session_id": "sess-tv", "text": "Dinner!"})
check("send_message", not e and last("POST", "/Sessions/sess-tv/Message")["body"] == {"Header": "Message", "Text": "Dinner!", "TimeoutMs": 8000})

t_, e = call("server_status")
check("server_status", not e and "Jellyfin 12.1.0" in t_ and "Platform: Linux" in t_ and "Restart pending" in t_ and "Movies 120" in t_ and "Streams now: 1 (1 transcoding)" in t_
      and "Scan Media Library 40%" in t_ and "Generate Trickplay Images (Failed)" in t_ and "Failed login by bob" in t_, t_)
t_, e = call("scan_library")
check("scan all", not e and last("POST", "/Library/Refresh"))
t_, e = call("scan_library", {"item_id": "m1", "replace_metadata": True})
check("refresh item", not e and last("POST", "/Items/m1/Refresh")["query"]["replaceAllMetadata"] == "true")
t_, e = call("scheduled_tasks")
check("tasks list", not e and "RUNNING 40%" in t_ and "last Failed" in t_, t_)
t_, e = call("scheduled_tasks", {"action": "run", "task": "trickplay"})
check("task run by partial name", not e and "Started: Generate Trickplay Images" in t_ and last("POST", "/ScheduledTasks/Running/t2"), t_)
t_, e = call("scheduled_tasks", {"action": "stop", "task": "RefreshLibrary"})
check("task stop by key", not e and last("DELETE", "/ScheduledTasks/Running/t1"))
t_, e = call("activity_log", {"only_warnings": True})
check("activity_log warnings only", not e and "Failed login by bob" in t_ and "started playing" not in t_, t_)

t_, e = call("manage_users")
check("users list", not e and "admin [admin]" in t_ and "kid [no password]" in t_, t_)
t_, e = call("manage_users", {"action": "create", "name": "guest", "password": "pw-1234567"})
check("user create", not e and "Created user guest" in t_ and last("POST", "/Users/New")["body"] == {"Name": "guest", "Password": "pw-1234567"}, t_)
t_, e = call("manage_users", {"action": "create", "name": "Kid"})
check("user create duplicate refused", e)
t_, e = call("manage_users", {"action": "disable", "name": "kid"})
b = last("POST", "/Users/u-kid/Policy")["body"]
check("user disable keeps policy", not e and b["IsDisabled"] is True and b["AuthenticationProviderId"] == "a", json.dumps(b))
t_, e = call("manage_users", {"action": "disable", "name": "admin"})
check("won't disable the connector's own user", e and "Refusing" in t_, t_)

# 8. MCP 2026-07-28 (stateless, _meta + headers)
MV = "2026-07-28"
def modern(method, params=None, i=100, headers=None, version=MV, name=None, caps=True):
    meta = {"io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"}}
    if caps: meta["io.modelcontextprotocol/clientCapabilities"] = {}
    p = dict(params or {}); p["_meta"] = meta
    hh = dict(H); hh.update({"MCP-Protocol-Version": version, "Mcp-Method": method, "Accept": "application/json, text/event-stream"})
    if name is not None: hh["Mcp-Name"] = name
    hh.update(headers or {})
    s, _, b = req("POST", "/mcp", {"jsonrpc": "2.0", "id": i, "method": method, "params": p}, hh)
    return s, json.loads(b) if b else None

s, r = modern("server/discover")
res = r["result"]
check("modern discover", s == 200 and res["resultType"] == "complete" and "2026-07-28" in res["supportedVersions"] and res["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "jellyfin", json.dumps(res)[:300])
s, r = modern("tools/list")
check("modern tools/list", s == 200 and [t["name"] for t in r["result"]["tools"]] == EXPECTED_TOOLS)
s, r = modern("tools/call", {"name": "list_libraries", "arguments": {}}, name="list_libraries")
check("modern tools/call", s == 200 and r["result"]["resultType"] == "complete" and "Movies" in r["result"]["content"][0]["text"])
s, r = modern("tools/call", {"name": "list_libraries", "arguments": {}}, name="other")
check("modern Mcp-Name mismatch -> 400 -32020", s == 400 and r["error"]["code"] == -32020)
s, r = modern("tools/list", version="2099-01-01")
check("unsupported version -> 400 -32022", s == 400 and r["error"]["code"] == -32022)
s, r = modern("skills/list")
check("no skills endpoint", s == 404)

# 9. garbage token
s, _, _ = req("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"}, {"authorization": "Bearer garbage"})
check("garbage token 401", s == 401)
print("ALL GOOD")
