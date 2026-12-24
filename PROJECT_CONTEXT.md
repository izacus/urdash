# Project Context: Modern External Web UI for UrBackup Server

## Goal
Build a modern, well-structured, responsive web UI for **UrBackup Server (tested on 2.5.39)** as an **external application** without modifying or forking the UrBackup Server backend.

---

## 1. How UrBackup Works Under the Hood (External Integration)

UrBackup's built-in web UI is a legacy client-side SPA (Bootstrap 3, jQuery, DataTables, jqPlot) that communicates exclusively with the server over HTTP JSON RPC:

- **Endpoint**: `POST /x?a=<action>` (`Content-Type: application/x-www-form-urlencoded`, `X-Requested-With: XMLHttpRequest`; responds with JSON)
- **Authentication**: Challenge-response login (`a=salt` → password hashing → `a=login` → returns `ses` session token passed on subsequent requests). In the native UI, `ses` is held only in JS memory, so full page reloads drop the session.
- **Observed RPC Actions**:
  - `a=status` — Client list (`id`, `uid`, `name`, `groupname`, `ip`, `online`, `lastseen`, `lastbackup`, `lastbackup_image`, `file_ok`, `image_ok`, `image_disabled`, `os_simple`, `os_version_string`, `client_version_string`, `processes`), user capability flags (`admin`, `allow_add_client`, `remove_client`), `server_identity`, `server_pubkey`, `client_downloads`.
  - `a=status_check` — Server storage/path health flags (`dir_error`, `max_path_str`, `system_err`).
  - `a=progress` — Active/queued jobs (`progress[]`, polled periodically) + recent 20 completed jobs (`lastacts[]`).
  - `a=backups` — Client list, per-client backup snapshots, and directory/file browser (+ file/ZIP download and restore actions).
  - `a=logs` — Historical log summaries, individual log details, live log stream, and email report configuration.
  - `a=usage`, `a=usagegraph`, `a=piegraph` — Storage usage table, time-series usage data (`day`/`month`/`year`), and per-client storage allocation.
  - `a=settings` — Scoped configuration reads/writes (`Server`, `Group`, `Client`, `Mail`, `LDAP/AD`).
  - `a=users` — User accounts and domain-level ACL rights.

### Verified UrBackup 2.5.39 Wire Protocol Quirks & Learnings
- **Form-encoded POSTs, JSON responses**: Sending `application/json` bodies causes UrBackup 2.5.39 to ignore form fields (including `ses`) and reply with `{"error": 1}` ("session expired"). Always send `application/x-www-form-urlencoded`.
- **Login hashing (raw 16-byte MD5 into PBKDF2)**: When `a=salt` returns `pbkdf2_rounds` (> 0):
  1. `raw_md5 = MD5(salt + password)` — **raw 16-byte digest**, NOT lowercase hex!
  2. `pw_hex = hex(PBKDF2-HMAC-SHA256(raw_md5, salt, pbkdf2_rounds, 32))`
  3. `final_hash = hex(MD5(rnd + pw_hex))`
  Sending hex MD5 into PBKDF2 fails with `{"api_version": 2, "error": 2}`.
- **Error codes**: `error: 1` = session expired / unauthenticated; `error: 2` = invalid username or password.
- **Indexing state in `a=progress`**: When a client is indexing files before transfer starts, UrBackup reports `pcdone: -1` (negative value); UI should render an indeterminate "Indexing…" state rather than `0%`.
- **Activity flags in `a=progress` (`lastacts[]`)**: Recent activities use flexible bool/int flags (`del`, `image`, `incremental`, `restore`, `resumed`) and may report positive `size_bytes` even on deletions (`del == true`), so UI should negate/display reclaimed deltas when `del` is set. Some rows omit `clientid` and must be matched to clients by `name`.
- **Logs default to Errors-only**: `a=logs` defaults to `ll=2` (Errors only), hiding clean incremental/full backups. Explicitly pass `ll=0` to fetch all log levels (Infos + Warnings + Errors). Summary rows omit `clientid` (match by `name`), and `logid=<id>` detail responses return newline-delimited `<level>-<unix_ts>-<message>` blobs (and omit `id`).
- **Storage usage (`a=usage`)**: Byte fields (`files`, `images`, `used`) can be serialized as scientific-notation floats (e.g. `8.58134e+10`), and rows may omit `id` (match by `name`). Recalculation is triggered via `a=usage` with `recalc=1`.
- **File browser (`a=backups&sa=files`)**: Modification timestamp is sent as `"mod"` (not just `"lm"`), alongside optional `"creat"` and `"access"` Unix timestamps.
- **Snapshot deletion (`a=backups&sa=backups`)**: File snapshots use `delete_now=<backup_id>`; image snapshots use `delete_now_image=<backup_id>`.
- **Server & Client settings (`a=settings&sa=general` / `sa=clientsettings`)**: Server-only general keys (`global_soft_fs_quota`, `backupfolder`, `max_sim_backups`, `cleanup_window`, `no_images`) are returned as flat top-level scalars, while all backup/client policy keys (`exclude_files`, `include_files`, `default_dirs`, `update_freq_*`, `max_file_*`, `min_file_*`, `image_letters`, etc.) are returned as **nested JSON objects**: `{ "value": "...", "use": bitmask, "value_group": "...", "value_client": "..." }` where per `server_settings.h`: **`1` = `c_use_group` (inherited)**, **`2` = `c_use_value` (overridden)**, **`4` = `c_use_value_client`**, and combinations (`3`, `5`, `6`, `7`) merge lists. Groups use **negative `t_clientid = -groupid`** (`navitems.groups`), and `sa=groupremove` takes numeric `id`. When saving settings, strip reserved RPC control keys (`a`, `sa`, `ses`, `t_clientid`, `t_groupname`, `t_group`) from user-supplied form fields.
- **Installed server version (`GET /`)**: `a=status` only returns `curr_version_str` (the latest available release for update checks), not the installed server version. Fetch `GET /` once and parse `#server_version_full` (e.g. `2.5.39`), caching it in the API client.
- **Downloads & Restores (`a=backups`, NOT `a=download`/`a=start_restore`)**: UrBackup 2.5.x has no `a=download` or `a=start_restore` actions (both return `404 Not Found`). All file/folder downloads and restores route through `a=backups`:
  - Folder/file `.ZIP` download: `GET /x?a=backups&sa=zipdl&clientid=<id>&backupid=<bid>&path=<path>&ses=<ses>`
  - Single-file download: `GET /x?a=backups&sa=filesdl&clientid=<id>&backupid=<bid>&path=<path>&ses=<ses>`
  - Restore to client: `POST /x?a=backups` with `sa=clientdl`, `clientid`, `backupid`, `path`, `ses` (returns `{"err": "client_not_online"}` or `{"err": "internal_error"}` on failure)
  - Proxy downloads through the BFF so `ses` is never exposed in browser URLs, history, or error logs; also guard against HTTP 200 `application/json` `{"error": ...}` or `{"err": "access_denied"}` responses.
- **Flexible JSON types**: Booleans are frequently returned as `0`/`1`, `"true"`/`"false"`, or JSON booleans; timestamps as integer/float/string Unix seconds. Deserializers must accept all variants.

### External Deployment Architectures (No UrBackup Modifications Required)
1. **Reverse Proxy + Static SPA**: Serve the new SPA via Nginx/Caddy/Traefik and proxy `/x` (and download paths) to UrBackup on the same origin (avoids CORS, streams downloads natively; SPA implements the salt/login handshake and persists `ses`).
2. **External App + Thin BFF / Proxy Container (Recommended)**: A lightweight backend container (Node/TS, Go, Next.js/SvelteKit, etc.) talks to UrBackup's `/x?a=...` API, provides proper `HttpOnly` cookie sessions, aggregates multi-call views (e.g., Client Hub), normalizes quirky payloads, and streams file/ZIP/installer downloads through.
- *Tip*: Keep UrBackup's native UI reachable on a fallback port/subdomain as an escape hatch for rare edge-case settings.

---

## 2. Current UrBackup UI Inventory (2.5.39)

### Top-Level Sections
1. **Status (Clients Table)**
   - Columns (default): Checkbox + row action dropdown, Computer name, Online, Last seen, Last file backup, File backup status.
   - Hidden/toggleable columns: Group name, Status, IP, Client version, Operating System.
   - Row actions: Incremental/Full file backup, Incremental/Full image backup, Remove client.
   - Bulk actions: Show all clients, Select all/none, Remove selected, With Selected (only file backups—image backups missing).
   - Client onboarding below table: Pre-configured installer downloads (Windows/Linux per client) + Add New Client panel (auto-discovery info, `server_identity`/`server_pubkey`, add Internet/active client by name, discover passive client across networks by IP/hostname).
2. **Activities**
   - **Active Jobs** (polled): Computer name, Action, Details, Progress, Files in queue, stop/pause controls.
   - **Last Activities** (last 20): ID, Computer name, Action, Details, Starting time, Required time, Used Storage (deletions show negative deltas).
3. **Backups (3-Level Drill-Down)**
   - Level 1: Clients list (`Computer name`, `Last file backup`).
   - Level 2: Client backups grouped by File / Image (`Backup time`, `Backup ID`, `Incremental`, `Size`, `Archived?`, `Delete` on non-latest).
   - Level 3: File browser with breadcrumb (`File`, `Size`, `Created`, `Last modified`, `Last accessed`, `List`/`Restore`/Download per row; `Download folder as ZIP` and `Restore folder to client` at folder level).
4. **Logs (3 Stacked Concerns on One Page)**
   - Historical logs table (Severity + Client filters; no search/pagination) → Detail view (`Level`, `Time`, `Message`, severity filter).
   - Live Log stream (client filter).
   - Email Reports configuration (recipients, trigger condition, min log level, custom report script).
5. **Statistics**
   - **Overview**: Storage usage line chart (`day | month | year`), Backup Statistics table (`Computer name`, `Images`, `Files`, `All`, `Sum`, `Recalculate statistics`), Storage allocation pie chart.
   - **Per-Client**: Storage usage line chart (`day | month | year`).
6. **Settings (~100+ Fields, 3-Tier Inheritance)**
   - Top bar mixes 4 tabs (**General**, **Mail**, **LDAP/AD**, **Users**) with scope switchers (**Clients** dropdown, **Groups** dropdown, **+ Add new group**).
   - **3-Tier Inheritance (`Server` → `Group` → `Client`)**: Clients with overrides have `*` suffix; each field has a 3-state toggle: Padlock (inherited), `A` (configured on client), Unlocked (overridden on server for this scope), plus global Reset.
   - **General Sub-Tabs (10 on Server scope)**:
     1. *Server* (14 fields: storage path, server URL, global file/image disables, auto-update, concurrency, cleanup window, DB auto-backup, local speed cap, global quota)
     2. *File Backups* (10 fields: intervals, min/max counts, excluded/included wildcard lists, default dirs)
     3. *Image Backups* (8 fields: intervals, min/max counts, volumes, VHD/VHDX format)
     4. *Permissions* (13 client-side capability checkboxes)
     5. *Client* (4 fields: startup delay, backup window, silent updates, soft client quota)
     6. *Archive* (dynamic rule builder: frequency, retention, archive window `*;*;*;*`, backup type, volumes)
     7. *Alerts* (7 fields: script selector, failure multipliers, emails, `[Important]` tag, recovery mail, nag interval)
     8. *Local/passive clients* (3 fields: speed, encryption, compression)
     9. *Internet/Active clients* (16 fields: server URL, proxy, speeds, hashing, monthly data caps, restore auth key)
     10. *Advanced* (33 fields: temp buffers, transfer modes, image styles, DB cache, symlinks, CBT volumes, concurrency per client/group, tray password, beta options)
   - **Group Scope**: Replaces `Server`/`Local` with **Group membership** (dual-listbox transfer UI + Delete group).
   - **Mail** (10 SMTP settings), **LDAP/AD** (12 settings, marked experimental), **Users** (CRUD + raw ACL table mapping domain strings like `browse_backups`/`start_backup` to numeric client IDs or `all`).

---

## 3. Core Domain Entities
1. **Client** — Identity, group, OS/version/IP, online status, backup health, installers, settings overrides.
2. **Group** — Client collection with shared policy overrides.
3. **Backup Snapshot** — Client-owned, File or Image, Full or Incremental, browsable/restorable/downloadable/deletable.
4. **Job / Activity** — Live progress or historical run with storage delta.
5. **Log & Live Stream** — Structured per-job logs + real-time tail.
6. **Storage Telemetry** — Global & per-client time-series usage and allocation.
7. **Policy & Access** — 3-tier settings (`Server → Group → Client`), Notifications (Mail + Alerts + Reports), Users/ACLs, LDAP/AD.

---

## 4. Key UX & IA Pain Points to Solve
1. **Fragmented Client Context**: Managing one client requires jumping across all 6 top-level tabs—there is no unified Client Detail page.
2. **Zero URL Routing & Fragile Auth**: No deep links or Back/Forward support; no current-user indicator or Logout button; reload drops session.
3. **Settings Overload & Opaque Inheritance**: ~100+ fields with no search, a 4,400+ char semicolon-delimited string crammed into a single-line input (`Excluded files`), scope pickers mixed into functional tabs, and raw syntax (`*;*;*;*`, `1-7/1-3`, raw ACL domains/IDs).
4. **Scattered Notifications**: SMTP is in `Settings → Mail`, alerts in `Settings → General → Alerts`, and reports at the bottom of `Logs`.
5. **Inconsistent Tables & Broken Responsiveness**: Heavy DataTables on 2 pages, unpaginated/unsearchable tables on Logs & Activities; mobile viewports clip status columns and break controls.

---

## 5. Recommended Modern IA Direction
- **App Shell**: Persistent left sidebar + top bar (global search/command palette, live jobs badge, user menu + Logout) with full URL routing (`/`, `/clients/:id`, `/clients/:id/backups/:backupId`, `/activities`, `/logs`, `/storage`, `/settings/...`).
- **Dashboard**: Fleet health KPIs, active jobs, recent failures/warnings, and storage trend.
- **Clients Hub**: Searchable fleet table + Add Client wizard (combining discovery, internet client setup, and installer downloads). Clicking a client opens a unified `/clients/:id` view with sub-tabs: **Overview**, **Backups & Restore**, **Activities**, **Logs**, **Storage**, and **Settings (Overrides)**.
- **Backups & Restore**: Modern tree/split-pane file browser with multi-select restore and ZIP download.
- **Activity & Logs Center**: Live jobs + searchable/paginated job history + filterable logs + live log tail drawer.
- **Unified Settings**: Searchable settings navigation separating **Backup Policies**, **Groups**, **Notifications** (Mail + Alerts + Reports), and **Access Control** (human-friendly permission checkboxes + LDAP/AD), with clear inheritance badges (`Inherited from <Group>`, `Overridden`, `Client-defined`) and structured editors for exclude/include lists and schedule windows.

---

## 6. Implemented Architecture (UrDash)
UrDash implements the **External App + Thin BFF** model as a single static Rust binary (`axum` + `askama` + `reqwest`/`rustls` + `rust-embed`, AGPL-3.0, zero Node/npm runtime dependencies):

- **Configuration & Listeners (`src/config.rs`, `src/main.rs`, `src/tls.rs`)**: All environment variables use the `URDASH_` prefix and have matching CLI flags (CLI takes precedence). HTTP (`URDASH_BIND`) and self-signed HTTPS (`URDASH_HTTPS_BIND`) are independently opt-in, can run simultaneously sharing one `Arc<SessionStore>`, and exit with a warning if neither is configured.
- **Reverse Proxy & Sessions (`src/session.rs`, `src/web.rs`)**: `URDASH_TRUSTED_PROXIES` follows standard Nextcloud/Express semantics — `X-Forwarded-Proto` and `X-Forwarded-Host` are honored only from matching peer IPs/CIDRs (other peers are still served with forwarded headers ignored). Login/sidebar display the public host rather than internal upstream URLs. Cookie extraction parses all `Cookie` headers (HTTP/2 RFC 9113 multi-header support).
- **Resilience & Diagnostics (`src/logging.rs`, `src/api/v2_5/`)**: Structured logger (`URDASH_LOG` / `--log-level`) logs upstream HTTP status, final URL, content-type, and body previews on `warn`/`error`. Upstream HTTP calls enforce timeouts and `redirect::Policy::none()`; PBKDF2 hashing caps rounds and runs in `spawn_blocking`; TLS handshakes enforce a 10s timeout.
- **UX Decisions**:
  - Grouped table sections (`.table-group-row`) by group name on Dashboard Fleet Status and Clients Hub.
  - Multi-select bulk backup triggers (Incr/Full File & Image) on Clients Hub instead of a global fleet incremental button.
  - Dashboard status stays green unless a full backup failed (no persistent yellow warning noise); "Custom override" badges appear only in Settings.
  - Clean tab titles without numeric counters on Client Detail; clickable folder rows in File Browser (no redundant `Open` button) with `.ZIP` and original-destination restore.
  - Paginated Logs table (10/page, scrollable) above the in-place Log Inspector.
  - Adaptive polling (1s when jobs are active, 3s when idle), `Indexing…` indicator for `pcdone < 0`, double-tap submit guards + loading feedback, true Light/Dark/Auto theming, and locale-aware dates (European fallback outside Americas).
- **Distribution**: Single GitHub Actions pipeline builds native `amd64`/`arm64` static musl binaries once for both `gcr.io/distroless/static-debian12:nonroot` Docker images (`ghcr.io/izacus/urdash`) and GitHub Releases.
