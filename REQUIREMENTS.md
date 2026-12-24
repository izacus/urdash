# UrDash — Requirements Specification

## 1. Purpose & Deployment Model
Build a modern, fast, responsive external web UI (**UrDash**) for **UrBackup Server (2.5.39+)** without modifying or forking the UrBackup Server backend.

- **Single-Binary Architecture**: Compiled as a single standalone Rust executable (`axum` + `tokio` + `askama` + `reqwest`/`rustls` + `rust-embed`) with all CSS, JS, and templates embedded and zero runtime dependencies.
- **Zero Frontend Build Step / Zero npm Bloat**: Vanilla modern CSS and plain JavaScript (split into pure testable `core.js` + thin DOM wiring `app.js`).
- **Stateless Mock Mode**: Default offline preview mode populated with representative UrBackup 2.5.39 data; intentionally read-only with no persistence.
- **Live Server Mode**: Enabled via `URDASH_URBACKUP_URL` environment variable; communicates with UrBackup over `POST /x?a=<action>`.

---

## 2. Environment Configuration
| Variable | Default | Purpose |
| --- | --- | --- |
| `URDASH_BIND` | `127.0.0.1:3000` | Listen address and port for UrDash (HTTPS by default with auto-generated self-signed cert) |
| `URDASH_TLS_HOSTS` | *(localhost, 127.0.0.1, ::1)* | Comma-separated extra hostnames/IPs to include as SANs in the self-signed certificate |
| `URDASH_TLS_DISABLE` | `false` | Set to `1` / `true` to serve plain HTTP (e.g. behind a TLS-terminating reverse proxy) |
| `URDASH_SESSION_IDLE_SECS` | `1800` | Sliding idle session timeout in seconds (mirrors UrBackup's 30-minute default) |
| `URDASH_URBACKUP_URL` | *(unset → mock mode)* | Base URL of upstream UrBackup Server (e.g. `https://backup.example.com`) |
| `URDASH_INSECURE_TLS` | `false` | Set to `1` / `true` / `yes` to disable upstream HTTPS certificate verification (e.g. self-signed certs); strict TLS verification is always enabled by default |

---

## 3. Version-Isolated Upstream API
- All server communication must be isolated behind a version-agnostic `UrBackupApi` async trait (`src/api/mod.rs`) with per-version implementations (starting with `src/api/v2_5/`) so future UrBackup server versions can be added without modifying UI routes.
- **Authentication & Sessions**:
  - Implement UrBackup 2.5.x's challenge-response login (`a=salt` → MD5 + PBKDF2-HMAC-SHA256 + `rnd` → `a=login`).
  - Store authenticated UrBackup `ses` tokens server-side mapped to CSPRNG `HttpOnly; SameSite=Lax` browser cookies (`src/session.rs`) so full page reloads preserve sessions.
  - Provide `/login` and `/logout` routes and handle upstream session expiry (`error: 1`) cleanly.
- **RPC Coverage**: `status`, `status_check`, `progress`, `backups` (file + image snapshots + file browser), `logs` (summaries + detail blob parser), `usage`, `usagegraph`, `settings` (Server / Group / Client read & write, including semicolon ↔ newline exclude-pattern conversion), `start_backup`, `stop_backup`, `add_client`, and passive discovery (`add_extra_client`).

---

## 4. Visual Design & UX Standards
- **Vantage-Inspired Aesthetic**: Clean, compact, data-dense infrastructure dashboard built in native modern CSS (CSS custom properties, `color-mix()`, hairline borders, tabular monospace numbers, collapsible sidebar, `Ctrl+K` quick-jump command palette).
- **UrBackup Brand Palette**:
  - Primary Blue `#1776B6` (light accent & buttons) / `#4BA8E6` (dark mode links, charts, active states)
  - Warm Gold `#DF9F47` & Deep Rust `#A74F17` (warnings, overrides, brand accent)
  - WCAG AA contrast (≥ 4.5:1) across Light, Dark, and Auto themes, with `color-scheme` set and theme applied before first paint (zero FOUC).
- **Responsive Design**: Clean desktop (`≥ 1024px`) and mobile (`390px`) layouts with a slide-over navigation drawer on `≤ 900px` and zero horizontal page overflow.

---

## 5. Functional Requirements by View

### 5.1 Dashboard (`/`)
- **3 Balanced KPI Cards**:
  1. **Backup Health**: Count of missed / delayed / failed jobs (or **All OK** when healthy). *(Do not show Online Clients or Active Jobs KPI cards.)*
  2. **Storage Used**: Current usage vs. soft quota with progress bar.
  3. **Log Alerts (7d)**: True 7-day error count with link to Logs.
- **Live Activity Card**: Shown when active jobs are running (progress bar, transferred/total, speed, ETA, queue count, Stop control).
- **Fleet Status Table**:
  - Sorted by **group** then **client name**.
  - Do **not** display client override badges on the Dashboard.
  - Clicking anywhere on a row navigates to `/clients/{id}` (supporting `Ctrl`/`Cmd+click` and preserving text selection).
- **Storage Trend (14d)** SVG chart & **Recent Activities** feed.

### 5.2 Clients Hub (`/clients`) & Add Client (`/clients/add`)
- Searchable fleet table showing online/last-seen status, **File Backup** status, **Image Backup** status, storage footprint, and quick actions (disabled when client is offline).
- **Add Client** (`/clients/add`):
  - Register Internet/active clients by name & group with live-generated, copyable **Windows installer URL** and shell-safe **Linux one-line installer command**.
  - Discover passive clients across networks by IP/hostname.
  - Display copyable `server_identity` and `server_pubkey` for LAN auto-discovery / manual setup.

### 5.3 Unified Client Detail (`/clients/:id`)
- Single client hub with 6 sub-tabs: **Overview**, **Backups & Restore**, **Activities**, **Logs**, **Storage**, **Settings & Overrides**.
- **Image Backup Support**: Include image backup actions (`Incr Image`, policy-aware when disabled) and an **Image Backups (VHD/VHDZ)** section alongside **File Snapshots**.
- **Backups & Restore**: Snapshot list (with Delete/Archive indicators), per-OS file browser with clickable multi-segment breadcrumbs, ZIP download, and file/folder restore controls (guarded when client is offline).
- **Storage Tab**: Per-client 14-day SVG storage trend and File vs. Image breakdown.

### 5.4 Activities (`/activities`) & Logs (`/logs`)
- **Activities**: Searchable across both Active Jobs (`Log`, `Pause`, `Stop`) and Recent Completed Activities (negative deltas for retention deletions, clear Restore badges).
- **Logs**: Clicking anywhere on a row in **Historical Runs** updates the **Log Inspector** panel beneath in-place via `/logs/inspector` (with `All / Warnings+ / Errors` severity filters and URL sync).

### 5.5 Storage (`/storage`)
- Global 14-day SVG storage trend chart, per-client allocation bars, and **Backup Statistics** table with a per-client **14d Growth** inline SVG sparkline + delta on every row, File/Image/Total columns, and a Total summary row.

### 5.6 Settings (`/settings`)
- **Scalable 3-Tab Layout**:
  1. **Server** (`/settings`) — Full-width Server Defaults.
  2. **Groups** (`/settings?scope=group`) — Master-detail split: searchable, scrollable group list on the left (`+ New`, member & override counts) and selected group's **Group Membership** + **Group Policy Overrides** on the right.
  3. **Clients** (`/settings?scope=client`) — Master-detail split: searchable, scrollable client list on the left (`*` / `Override` badges) and selected client's **Client Policy Overrides** (`Server → <Group> → <Client>`) on the right.
- **Section Grouping**: Group settings under titled section headers (**Server**, **Image Backups**, **File Backups**) rather than repeating category pills on every row; search hides empty sections.
- **Interactive Overrides**: Inherited fields start locked (`disabled`) with their source badge (`Inherited from Server` / `Inherited from <Group>`). Clicking **Override** unlocks the field; clicking **Reset** restores the inherited value and locks it again.
- **Live Save**: Real `POST /settings` form writes to UrBackup via `UrBackupApi::save_settings` in live mode and remains stateless in mock mode.

---

## 6. Security, Caching & Testing Requirements
- **XSS & Injection Defense**: No inline `onclick` with template variables (use `data-*` attributes), no `innerHTML` with dynamic data, strict internal URL validation (blocking `javascript:`, `//`, `/\`, control chars), POSIX single-quote escaping on generated shell commands, server-side `?backup=` ownership checks, `?path=` traversal sanitization & percent-encoding, `?tab=` allowlisting, and styled 404/error responses.
- **HTTP Headers & Caching**: Set `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: same-origin` on all responses; serve `/static/*` with `Cache-Control: no-cache`, `ETag`, and `304 Not Modified` revalidation.
- **Automated Tests**:
  - **Rust** (`cargo test --offline`): Upstream UrBackup 2.5 DTO/quirks parsing, PBKDF2-SHA256 + MD5 auth hashing, full HTTP round-trip tests against a local mock UrBackup server, `SessionStore` tests, and Axum route/security/regression tests.
  - **JavaScript** (`node --test tests/js/core.test.js`): Zero-dependency Node built-in tests covering every pure helper and edge case in `static/js/core.js`.
