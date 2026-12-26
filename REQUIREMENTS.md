# UrDash — Requirements Specification

## 1. Purpose & Deployment Model
Build a modern, fast, responsive external web UI (**UrDash**) for **UrBackup Server (2.5.39+)** without modifying or forking the UrBackup Server backend.

- **Single-Binary Architecture**: Compiled as a single standalone Rust executable (`axum` + `tokio` + `askama` + `reqwest`/`rustls` + `rust-embed`) with all CSS, JS, and templates embedded and zero runtime dependencies.
- **Zero Frontend Build Step / Zero npm Bloat**: Vanilla modern CSS and plain JavaScript (split into pure testable `core.js` + thin DOM wiring `app.js`).
- **Stateless Mock Mode**: Default offline preview mode populated with representative UrBackup 2.5.39 data; intentionally read-only with no persistence.
- **Live Server Mode**: Enabled via `URDASH_URBACKUP_URL` environment variable; communicates with UrBackup over `POST /x?a=<action>`.

---

## 2. Configuration (Environment Variables & CLI Flags)
All environment variables are prefixed with `URDASH_` and have equivalent CLI flags (CLI overrides env). Omitting a bind disables that protocol; omitting both logs a warning and exits with code 1.

| Variable | CLI Flag | Default | Purpose |
| --- | --- | --- | --- |
| `URDASH_BIND` | `-b`, `--bind <ADDR>` | *(unset; `0.0.0.0:3000` in Docker)* | HTTP listen address and port (`off` or unset to disable HTTP) |
| `URDASH_HTTPS_BIND` | `--https-bind <ADDR>` | *(unset; `0.0.0.0:3443` in Docker)* | HTTPS listen address and port with auto-generated self-signed cert (`off` or unset to disable HTTPS) |
| `URDASH_TLS_DISABLE` | `--tls-disable[=BOOL]` | `false` | Disable the HTTPS listener completely |
| `URDASH_TLS_HOSTS` | `--tls-hosts <HOSTS>` | `localhost,127.0.0.1,::1` | Comma-separated extra hostnames/IPs to include as SANs in the self-signed certificate |
| `URDASH_SESSION_IDLE_SECS` | `--session-idle-secs <SEC>` | `1800` | Sliding idle session timeout in seconds (`60`–`2592000`; mirrors UrBackup's 30-minute default) |
| `URDASH_URBACKUP_URL` | `-u`, `--urbackup-url <URL>` | *(unset → mock mode)* | Base URL of upstream UrBackup Server (e.g. `https://backup.example.com`) |
| `URDASH_INSECURE_TLS` | `--insecure-tls[=BOOL]` | `false` | Disable upstream HTTPS certificate verification (e.g. self-signed certs); strict TLS verification is enabled by default |
| `URDASH_LOG` | `-l`, `--log-level <LEVEL>` | `info` | Structured log verbosity (`off`, `error`, `warn`, `info`, `debug`, `trace`) |
| `URDASH_TRUSTED_PROXIES` | `--trusted-proxies <CIDRS>` | *(unset)* | Comma-separated proxy IPs/CIDRs whose `X-Forwarded-Proto` and `X-Forwarded-Host` headers are trusted (unmatched peers are still served with forwarded headers ignored) |

---

## 3. Version-Isolated Upstream API
- All server communication must be isolated behind a version-agnostic `UrBackupApi` async trait (`src/api/mod.rs`) with per-version implementations (starting with `src/api/v2_5/`) so future UrBackup server versions can be added without modifying UI routes.
- **Authentication & Sessions**:
  - Implement UrBackup 2.5.x's challenge-response login (`a=salt` → raw 16-byte MD5 + PBKDF2-HMAC-SHA256 in `spawn_blocking` with capped rounds + `rnd` → `a=login`).
  - Store authenticated UrBackup `ses` tokens server-side in a single shared `Arc<SessionStore>` across HTTP and HTTPS listeners, mapped to CSPRNG `HttpOnly; SameSite=Lax` browser cookies (`src/session.rs`) with HTTP/2 multi-header `Cookie` parsing.
  - Provide `/login` and `/logout` routes, show the public host (`Host`/`X-Forwarded-Host`) rather than internal upstream URLs, and map `error: 1` (session expired) and `error: 2` (invalid credentials) cleanly.
- **RPC Coverage**: `status`, `status_check`, `progress`, `backups` (file + image snapshots, file browser, snapshot delete, restore via `sa=clientdl`, proxied `.ZIP` via `sa=zipdl` and single-file via `sa=filesdl`), `logs` (all levels via `ll=0` + detail blob parser), `usage` (including `recalc=1`), `usagegraph`, `settings` (Server / Group / Client read & write, group add/remove, semicolon ↔ newline exclude-pattern conversion), `start_backup`, `stop_backup`, `add_client`, `add_extra_client`, and cached installed server version from `GET /` (`#server_version_full`).

---

## 4. Visual Design & UX Standards
- **Vantage-Inspired Aesthetic**: Clean, compact, data-dense infrastructure dashboard built in native modern CSS (CSS custom properties, `color-mix()`, hairline borders, tabular monospace numbers, collapsible sidebar, `Ctrl+K` quick-jump command palette).
- **UrBackup Brand Palette**:
  - Primary Blue `#1776B6` (light accent & buttons) / `#4BA8E6` (dark mode links, charts, active states)
  - Warm Gold `#DF9F47` & Deep Rust `#A74F17` (warnings, overrides, brand accent)
  - WCAG AA contrast (≥ 4.5:1) across Light, Dark, and Auto themes, with explicit `color-scheme: only light` for Light mode and theme applied before first paint (zero FOUC).
- **Locale & Interactive Feedback**:
  - Browser-locale date/time formatting with European `DD.MM.YYYY, HH:MM` fallback when `en-US` runs outside Americas timezones.
  - Double-tap submit guards (`createSubmitGuard()`), top indeterminate progress bar, inline button loading spinners, `AbortController` on AJAX log fetches, and `pageshow` bfcache reset.
- **Responsive Design**: Clean desktop (`≥ 1024px`) and mobile (`390px`) layouts with a slide-over navigation drawer on `≤ 900px` and zero horizontal page overflow.

---

## 5. Functional Requirements by View

### 5.1 Dashboard (`/`)
- **3 Balanced KPI Cards**:
  1. **Backup Health**: Count of failed full backups (or **All OK** when healthy). Do not show yellow warning status unless a full backup failed. *(Do not show Online Clients or Active Jobs KPI cards.)*
  2. **Storage Used**: Current usage vs. real live soft quota (`global_soft_fs_quota`) with progress bar.
  3. **Log Alerts (7d)**: True 7-day error count with link to Logs.
- **Live Activity Card & Adaptive Polling**: Shown when active jobs are running (progress bar, indeterminate `Indexing…` indicator when `pcdone < 0`, transferred/total, speed, ETA, queue count, Stop control). Polls every **1s** when active jobs are present and **3s** when idle.
- **Fleet Status Table**:
  - Grouped into styled `.table-group-row` section headers by **group**, sorted by **group** then **client name**.
  - Online/offline state is indicated by the status dot next to the client name; being **Offline** does **not** overwrite a `Healthy` backup status badge.
  - For large fleets (`> 20` clients), Dashboard prioritizes alerts (failed/overdue/no-paths, then recent errors) and active jobs first, caps the table at 20 rows, and shows a summary footer linking to `/clients`.
  - Do **not** display "Custom override" badges anywhere outside Settings.
  - Clicking anywhere on a row navigates to `/clients/{id}` (supporting `Ctrl`/`Cmd+click` and preserving text selection).
- **Storage Trend (14d)** SVG chart & **Recent Activities** feed.

### 5.2 Clients Hub (`/clients`) & Add Client (`/clients/add`)
- Searchable fleet table grouped into `.table-group-row` section headers by group, showing online/last-seen status, **File Backup** status, **Image Backup** status, storage footprint, and quick actions (disabled when client is offline).
- **Bulk Backup Selection**: Multi-select checkboxes (including Select All) to trigger any backup type (`Incr File`, `Full File`, `Incr Image`, `Full Image`) across selected clients, cleanly skipping offline clients.
- **Add Client** (`/clients/add`):
  - Register Internet/active clients by name & group with live-generated, copyable **Windows installer URL** and shell-safe **Linux one-line installer command**.
  - Discover passive clients across networks by IP/hostname.
  - Display copyable `server_identity` and `server_pubkey` for LAN auto-discovery / manual setup.

### 5.3 Unified Client Detail (`/clients/:id`)
- Single client hub with 6 clean sub-tabs (no numeric counts in tab titles): **Overview**, **Backups & Restore**, **Activities**, **Logs**, **Storage**, **Settings & Overrides**.
- **Image Backup Support**: Include image backup actions (`Incr Image`, policy-aware when disabled) and an **Image Backups (VHD/VHDZ)** section alongside **File Snapshots**.
- **Backups & Restore**: Snapshot history switcher and snapshot list (with Delete/Archive indicators), per-OS file browser with clickable multi-segment breadcrumbs, clickable folder rows to open folders (no redundant `Open` button), `.ZIP` download, and original-destination restore for top-level folders, subfolders, and individual files (guarded when client is offline).
- **Logs Tab**: Shows all recent client logs (full and incremental backups via `ll=0`).
- **Storage Tab**: Per-client 14-day SVG storage trend and File vs. Image breakdown.

### 5.4 Activities (`/activities`) & Logs (`/logs`)
- **Activities**: Searchable across both Active Jobs (`Log`, `Pause`, `Stop`, `Indexing…` state) and Recent Completed Activities (negative deltas for retention deletions, clear Restore badges), with adaptive 1s/3s polling.
- **Logs**: Paginated **Historical Runs** table (10 items/page, scrollable container, deep-link auto-paging); clicking anywhere on a row updates the **Log Inspector** panel beneath in-place via `/logs/inspector` (with `All / Warnings+ / Errors` severity filters and URL sync).

### 5.5 Storage (`/storage`)
- Global 14-day SVG storage trend chart, per-client allocation bars, and **Backup Statistics** table with a per-client **14d Growth** inline SVG sparkline + delta on every row, File/Image/Total columns, and a Total summary row.

### 5.6 Settings (`/settings`)
- **Scalable 3-Tab Layout**:
  1. **Server** (`/settings`) — Full-width Server Defaults.
  2. **Groups** (`/settings?scope=group`) — Master-detail split: searchable, scrollable group list on the left (`+ New`, member & override counts) and selected group's **Group Membership** + **Group Policy Overrides** on the right.
  3. **Clients** (`/settings?scope=client`) — Master-detail split: searchable, scrollable client list on the left (`*` / `Override` badges) and selected client's **Client Policy Overrides** (`Server → <Group> → <Client>`) on the right.
- **Section Grouping**: Group settings under titled section headers (**Server**, **Image Backups**, **File Backups**) rather than repeating category pills on every row; search hides empty sections.
- **Interactive Overrides**: Inherited fields start locked (`disabled`) with their source badge (`Inherited from Server` / `Inherited from <Group>`). Clicking **Override** unlocks the field; clicking **Reset** restores the inherited value and locks it again.
- **Live Save & Non-Destructive Integrity (Non-Negotiable)**:
  - Real `POST /settings` form writes to UrBackup via `UrBackupApi::save_settings` in live mode and remains stateless in mock mode.
  - **NEVER write any setting value that has not been explicitly changed in the UI, and be as conservative as possible when modifying any setting**:
    - **Dirty-only submission**: Untouched setting rows and their hidden `.use` inputs MUST NOT be submitted on Save (only fields the user actively edited or explicitly toggled via Override/Reset may be sent).
    - **Fail closed**: Never leak mock defaults into live mode; if live settings fail to load or return an empty map, show an error alert and disable **Save** and **Reset All**.
    - **Strict per-scope allowlist & validation**: Only forward keys explicitly allowed for the active scope (`Server` vs `Group`/`Client`); reject empty `backupfolder`, reject `Client(0)`, and never modify unlisted server-side settings or archival rules.
    - **Safe group targeting**: Group reads/writes MUST resolve a positive group ID (`t_clientid = -groupid`) and group deletion (`sa=groupremove`) MUST pass numeric `id = groupid` — never `0` (Server Defaults). Reject `"Default"` or unknown group names before issuing any write/delete RPC.
    - **Conservative bitmask & option handling**: Preserve UrBackup's exact `use` bitmask (`1` = `c_use_group` inherited, `2` = `c_use_value` overridden, `4` = `c_use_value_client`, `3/5/6/7` = merged); validate `1..=7` before bitmasking (`0`/`-1` treated as inherited); keep merged (`3/6/7`) and client-configured (`4/5`) fields disabled until explicitly overridden; preserve unknown `<select>` values rather than coercing them.
    - **Scope-accurate fields**: Only display settings valid for the active scope (e.g., `no_images` and `image_file_format` are Server-only; `image_file_format` uses a `<select>` dropdown with UrBackup's exact format codes; `default_dirs`, `include_files`, and `exclude_files` are available across Server, Group, and Client scopes).
    - **Mandatory safety & fuzz testing**: Every settings read, write, clear, override, reset, group-delete, and pattern-parsing path MUST be exhaustively tested with deterministic fuzzing and an UrBackup-2.5.x-faithful `settings_db.settings` simulator (`tests/settings_safety.rs`) before shipping any change.

---

## 6. Security, Caching & Testing Requirements
- **XSS & Injection Defense**: No inline `onclick` with template variables (use `data-*` attributes), no `innerHTML` with dynamic data, strict internal URL validation (blocking `javascript:`, `//`, `/\`, control chars), POSIX single-quote escaping on generated shell commands, server-side `?backup=` ownership checks, `?path=` traversal sanitization & percent-encoding, `?tab=` allowlisting, and styled 404/error responses.
- **HTTP Headers & Caching**: Set `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: same-origin` on all responses; serve `/static/*` with `Cache-Control: no-cache`, `ETag`, and `304 Not Modified` revalidation.
- **Error Logging & Observability**: Every upstream RPC/download failure, HTTP 5xx/502 error response returned to the browser, and template rendering failure MUST be logged via the structured logger (`src/logging.rs`) at `WARN` or `ERROR` level with the redacted request URL/action, HTTP status, content-type, and truncated body preview (never leaking `ses` tokens or credentials).
- **Security Hardening**: CSRF origin check on POSTs, reserved-key stripping on `save_settings`, `ses` redaction in `Debug` & error logs, log-injection control-character stripping, `reqwest` timeouts + `Policy::none()`, 10s TLS handshake timeout, and `URDASH_TRUSTED_PROXIES` CIDR gating for forwarded headers.
- **Automated Tests & CI/Release**:
  - **Rust** (`cargo test --offline`): Upstream UrBackup 2.5 DTO/quirks parsing, PBKDF2-SHA256 + MD5 auth hashing, full HTTP round-trip tests against a local mock UrBackup server, `SessionStore` tests, CLI/env config & trusted-proxy tests, Axum route/security/regression tests, and the dedicated **Settings Safety Suite** (`tests/settings_safety.rs`) enforcing non-destructive Server/Group/Client settings invariants against an UrBackup-faithful SQLite model (plus optional env-gated `live_upstream` smoke test via `URDASH_TEST_*`).
  - **JavaScript** (`node --test tests/js/core.test.js`): Zero-dependency Node built-in tests covering every pure helper and edge case in `static/js/core.js`.
  - **CI & Packaging** (`.github/workflows/build.yml`): Single pipeline running Rust + JS tests, building native static musl binaries (`amd64` + `arm64`) once, publishing multi-arch `gcr.io/distroless/static-debian12:nonroot` Docker images (`ghcr.io/izacus/urdash`) and GitHub Releases under AGPL-3.0.
