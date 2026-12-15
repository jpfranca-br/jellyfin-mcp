// Tiny fake Jellyfin API for tests. Records every request; GET /__calls returns them.
import http from "node:http";

const KEY = "test-key";
const calls = [];
const users = [
  { Id: "u-admin", Name: "admin", HasPassword: true, LastActivityDate: "2026-12-14T20:00:00Z", Policy: { IsAdministrator: true, IsDisabled: false, AuthenticationProviderId: "a", PasswordResetProviderId: "p" } },
  { Id: "u-kid", Name: "kid", HasPassword: false, Policy: { IsAdministrator: false, IsDisabled: false, AuthenticationProviderId: "a", PasswordResetProviderId: "p" } },
];
const movie = { Id: "m1", Name: "Arrival", Type: "Movie", ProductionYear: 2016, RunTimeTicks: 69_600_000_000, CommunityRating: 7.9, OfficialRating: "PG-13", UserData: { Played: false, PlaybackPositionTicks: 12_000_000_000, PlayedPercentage: 17, IsFavorite: true } };
const series = { Id: "s1", Name: "Severance", Type: "Series", ProductionYear: 2022, UserData: { UnplayedItemCount: 3 } };
const ep = { Id: "e1", Name: "Good News About Hell", Type: "Episode", SeriesName: "Severance", SeriesId: "s1", ParentIndexNumber: 1, IndexNumber: 1, RunTimeTicks: 34_000_000_000, UserData: { Played: true } };
const sessions = [
  { Id: "sess-tv", UserName: "admin", DeviceName: "Living room TV", Client: "Jellyfin Tizen", ApplicationVersion: "1.9", SupportsRemoteControl: true, LastActivityDate: "2026-12-15T11:00:00Z",
    NowPlayingItem: ep, PlayState: { PositionTicks: 6_000_000_000, IsPaused: false, PlayMethod: "Transcode" }, TranscodingInfo: { TranscodeReasons: ["AudioCodecNotSupported"] } },
  { Id: "sess-web", UserName: "admin", DeviceName: "Firefox", Client: "Jellyfin Web", SupportsRemoteControl: false },
];

http
  .createServer(async (req, res) => {
    const u = new URL(req.url, "http://x");
    let body = "";
    for await (const c of req) body += c;
    if (u.pathname === "/__calls") return res.end(JSON.stringify(calls));
    calls.push({ method: req.method, path: u.pathname, query: Object.fromEntries(u.searchParams), body: body ? JSON.parse(body) : null });
    const send = (code, obj) => {
      res.writeHead(code, { "content-type": "application/json" });
      res.end(obj === undefined ? "" : JSON.stringify(obj));
    };
    if (u.pathname === "/System/Info/Public") return send(200, { Id: "srv1", ServerName: "test", Version: "12.1.0" });
    if (!String(req.headers.authorization || "").includes(`Token="${KEY}"`)) return send(401, { title: "Unauthorized" });
    const p = `${req.method} ${u.pathname}`;
    switch (p) {
      case "GET /Users": return send(200, users);
      case "GET /Items":
        if (u.searchParams.get("limit") === "0") return send(200, { Items: [], TotalRecordCount: 42 });
        return send(200, { Items: [movie, series], TotalRecordCount: 57 });
      case "GET /Items/m1": return send(200, { ...movie, Overview: "<p>Linguist meets aliens.</p>", Genres: ["Sci-Fi", "Drama"], People: [{ Name: "Denis Villeneuve", Type: "Director" }, { Name: "Amy Adams", Type: "Actor", Role: "Louise" }],
        MediaSources: [{ Path: "/media/movies/Arrival.mkv", Size: 4_500_000_000, Container: "mkv", MediaStreams: [{ Type: "Video", Index: 0, DisplayTitle: "1080p HEVC", Width: 1920, Height: 800 }, { Type: "Audio", Index: 1, DisplayTitle: "English DTS 5.1" }, { Type: "Subtitle", Index: 2, DisplayTitle: "Português" }] }],
        ProviderIds: { Imdb: "tt2543164" } });
      case "GET /Items/missing": return send(404, { title: "Not Found", detail: "Item not found" });
      case "GET /UserViews": return send(200, { Items: [{ Id: "lib-movies", Name: "Movies", CollectionType: "movies" }, { Id: "lib-tv", Name: "Shows", CollectionType: "tvshows" }] });
      case "GET /Library/VirtualFolders": return send(200, [{ ItemId: "lib-movies", Locations: ["/media/movies"] }]);
      case "GET /Items/Latest": return send(200, [series, movie, { Id: "o1", Name: "South Park S29E06", Type: "Episode", ParentIndexNumber: 29, IndexNumber: 6 }, { Id: "o2", Name: "Extras", Type: "Episode", SeriesName: "Odd Show" }]);
      case "GET /UserItems/Resume": return send(200, { Items: [movie] });
      case "GET /Shows/NextUp": return send(200, { Items: [{ ...ep, Id: "e2", IndexNumber: 2, Name: "Half Loop", UserData: {} }] });
      case "GET /Shows/s1/Episodes": return send(200, { Items: [ep], TotalRecordCount: 1 });
      case "GET /Items/m1/Similar": return send(200, { Items: [series], TotalRecordCount: 1 });
      case "POST /UserPlayedItems/m1": case "DELETE /UserPlayedItems/m1": case "POST /UserFavoriteItems/m1": case "DELETE /UserFavoriteItems/m1":
        return send(200, { Played: true });
      case "GET /Sessions": return send(200, sessions);
      case "POST /Sessions/sess-tv/Playing": case "POST /Sessions/sess-tv/Playing/Pause": case "POST /Sessions/sess-tv/Playing/Seek": case "POST /Sessions/sess-tv/Message":
        return send(204);
      case "GET /System/Info": return send(200, { ServerName: "test", Version: "12.1.0", OperatingSystemDisplayName: "Linux", HasPendingRestart: true });
      case "GET /Items/Counts": return send(200, { MovieCount: 120, SeriesCount: 30, EpisodeCount: 900 });
      case "GET /ScheduledTasks": return send(200, [
        { Id: "t1", Key: "RefreshLibrary", Name: "Scan Media Library", Category: "Library", State: "Running", CurrentProgressPercentage: 40, LastExecutionResult: { Status: "Completed", EndTimeUtc: "2026-12-15T03:00:00Z" } },
        { Id: "t2", Key: "TrickplayImages", Name: "Generate Trickplay Images", Category: "Library", State: "Idle", LastExecutionResult: { Status: "Failed", EndTimeUtc: "2026-12-14T03:00:00Z" } },
      ]);
      case "POST /ScheduledTasks/Running/t2": case "DELETE /ScheduledTasks/Running/t1": return send(204);
      case "GET /System/ActivityLog/Entries": return send(200, { Items: [
        { Date: "2026-12-15T10:00:00Z", Severity: "Error", Name: "Failed login by bob", ShortOverview: "IP 1.2.3.4" },
        { Date: "2026-12-15T09:00:00Z", Severity: "Information", Name: "admin started playing Arrival" },
      ] });
      case "POST /Library/Refresh": case "POST /Items/m1/Refresh": return send(204);
      case "POST /Users/New": return send(200, { Id: "u-new", Name: body ? JSON.parse(body).Name : "?" });
      case "POST /Users/u-kid/Policy": return send(204);
      default: return send(404, { title: "Not Found", detail: `mock has no ${p}` });
    }
  })
  .listen(9556, () => console.log("mock jellyfin on :9556"));
