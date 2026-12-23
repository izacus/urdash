# UrDash — Modern External Web UI for UrBackup Server

A fast, single-binary, responsive external web UI for **UrBackup Server (tested on 2.5.39)** built in Rust (`axum` + `askama` + `reqwest`/`rustls` + `rust-embed`) with zero Node/npm runtime or build dependencies.

## Features
- **Single Standalone Binary & Tiny Container**: All HTML templates, CSS, and JavaScript are compiled directly into the executable. Multi-arch (`linux/amd64`, `linux/arm64`) static musl Docker images run on `gcr.io/distroless/static-debian12:nonroot` (~2 MB base, non-root, no shell).
- **Dual HTTP + Native HTTPS Out of the Box**: Serves HTTP (`:3000`) and HTTPS (`:3443`) simultaneously with an auto-generated self-signed X.509 certificate in pure Rust (`rcgen` + `rustls`, HTTP/1.1 & HTTP/2).
- **Persistent `HttpOnly` Sessions**: Implements UrBackup's challenge-response auth (`a=salt` → raw MD5 + PBKDF2-HMAC-SHA256 → `a=login`) with `SameSite=Lax` + CSRF `Sec-Fetch-Site` defense and mirrors UrBackup's 30-minute sliding idle session timeout.
- **Adaptive Live Updates**: Dashboard and Activities auto-refresh every **1 second** while any backup/indexing job is active (including animated indeterminate bars during client indexing) and relax to **3 seconds** when idle, pausing in background tabs.
- **Full Live Operations**: Multi-select bulk backups (Incr/Full File & Image), single-client backups, stop active jobs, file/folder browser with snapshot history switching, restore to original destination, proxied file/`.ZIP` downloads (never leaking upstream session tokens), snapshot deletion, client registration & passive discovery, storage recalculation, and group management.
- **Vantage-Inspired UI with UrBackup Brand Palette**: Native modern CSS (Light / Dark / Auto before first paint), collapsible sidebar, `Ctrl + K` quick-jump palette, in-place Log Inspector, per-client 14-day storage sparklines, browser-locale date formatting (European fallback), double-tap submit protection with loading spinners & top progress bar, and scalable 3-tier Settings (`Server`, `Groups`, `Clients`).
- **Version-Isolated Upstream API**: Server RPC logic lives behind the `UrBackupApi` trait (`src/api/mod.rs`) with versioned implementations (`src/api/v2_5/`).
- **Stateless Mock Mode**: Run without `URBACKUP_URL` / `--urbackup-url` to preview and test the full UI offline.

---

## Quick Start

### Build from Source
```bash
cargo build --release
```

### Run in Mock Mode (Default)
```bash
./target/release/urdash
# UrDash listening on http://127.0.0.1:3000 AND https://127.0.0.1:3443 (self-signed TLS, session idle TTL 1800s)
```

### Run Against a Live UrBackup Server

**Using CLI flags (works identically on Linux, macOS, and Windows):**
```bash
./target/release/urdash \
  --urbackup-url https://backup.example.com \
  --bind 0.0.0.0:3000 \
  --https-bind 0.0.0.0:3443 \
  --tls-hosts urdash.lan,192.168.1.10
```

**Using environment variables (PowerShell):**
```powershell
$env:URBACKUP_URL = "https://backup.example.com"
$env:URDASH_BIND = "0.0.0.0:3000"
$env:URDASH_HTTPS_BIND = "0.0.0.0:3443"
$env:URDASH_TLS_HOSTS = "urdash.lan,192.168.1.10"
.\target\release\urdash.exe
```

Then open `https://<host>:3443/login` (or `http://<host>:3000/login`) and sign in with your UrBackup credentials.

---

## Docker (amd64 & arm64)

Multi-arch images (`linux/amd64`, `linux/arm64`) are built automatically via GitHub Actions and published to GitHub Container Registry (`ghcr.io`):

```bash
docker run -d --name urdash \
  --restart unless-stopped \
  -p 3000:3000 \
  -p 3443:3443 \
  -e URBACKUP_URL="https://backup.example.com" \
  -e URDASH_TLS_HOSTS="urdash.lan,192.168.1.10" \
  ghcr.io/<owner>/urdash:latest
```

**Docker Compose:**
```yaml
services:
  urdash:
    image: ghcr.io/<owner>/urdash:latest
    restart: unless-stopped
    ports:
      - "3000:3000"
      - "3443:3443"
    environment:
      URBACKUP_URL: "https://backup.example.com"
      URDASH_TLS_HOSTS: "urdash.lan,192.168.1.10"
      # URBACKUP_INSECURE_TLS: "true" # if upstream uses a self-signed cert
```

Or build locally:
```bash
docker build -t urdash .
docker run --rm -p 3000:3000 -p 3443:3443 -e URBACKUP_URL="https://backup.example.com" urdash
```

---

## Configuration (Environment Variables & CLI Flags)

Every environment variable can also be passed as a CLI flag (CLI flags take precedence over environment variables; run `urdash --help` for full usage).

| Environment Variable | CLI Flag | Default | Description |
| --- | --- | --- | --- |
| `URDASH_BIND` | `-b`, `--bind <ADDR>` | `127.0.0.1:3000` | HTTP listen address and port (`0.0.0.0:3000` in Docker). |
| `URDASH_HTTPS_BIND` | `--https-bind <ADDR>` | `127.0.0.1:3443` | HTTPS listen address and port (`0.0.0.0:3443` in Docker; set to `off` to disable). |
| `URDASH_TLS_DISABLE` | `--tls-disable[=BOOL]` | `false` | Disable the HTTPS listener completely. |
| `URDASH_TLS_HOSTS` | `--tls-hosts <HOSTS>` | `localhost,127.0.0.1,::1` | Comma-separated extra hostnames or IP addresses added as SANs to the auto-generated self-signed TLS certificate. |
| `URDASH_SESSION_IDLE_SECS` | `--session-idle-secs <SEC>` | `1800` | Sliding idle session timeout in seconds (minimum `60`). Defaults to 30 minutes to mirror UrBackup Server's upstream session lifetime. |
| `URBACKUP_URL` | `-u`, `--urbackup-url <URL>` | *(unset)* | Base URL of the upstream UrBackup Server (e.g. `https://backup.example.com` or `http://127.0.0.1:55414`). When unset, UrDash runs in stateless read-only mock mode. |
| `URBACKUP_INSECURE_TLS` | `--insecure-tls[=BOOL]` | `false` | Disable HTTPS certificate verification when connecting to the upstream UrBackup Server (e.g. self-signed upstream certificates). Strict TLS verification is enabled by default. |
| — | `-h`, `--help` | — | Print CLI usage and exit. |
| — | `-V`, `--version` | — | Print version and exit. |

---

## Project Structure

```text
src/
  lib.rs                      # Crate module exports
  main.rs                     # Entrypoint serving HTTP + self-signed HTTPS
  config.rs                   # Environment variable & CLI flag parser
  web.rs                      # Axum router, views, live hydration, CSRF guard, security headers
  models.rs                   # Shared domain models
  mock.rs                     # Stateless read-only mock dataset
  session.rs                  # HttpOnly cookie store with sliding idle TTL
  tls.rs                      # Self-signed HTTPS server (rcgen + tokio-rustls)
  api/
    mod.rs                    # Version-agnostic UrBackupApi trait & factory
    v2_5/
      auth.rs                 # UrBackup 2.5.x salt -> raw MD5 -> PBKDF2-SHA256 -> login handshake
      dto.rs                  # 2.5.x raw JSON DTOs & payload normalizers
      client.rs               # Reqwest HTTP RPC client implementing UrBackupApi
templates/                    # Askama HTML templates & partials
static/
  css/vantage.css             # Native CSS design system (UrBackup brand palette)
  js/core.js                  # Pure, DOM-free testable UI logic
  js/app.js                   # Thin DOM event wiring (polling, submit guards, locale dates)
tests/
  common/fake_urbackup.rs     # Reusable fake UrBackup 2.5.x HTTP server for tests
  api_v25_http.rs             # Upstream 2.5.x HTTP protocol round-trip tests
  integration.rs              # Full web route, live workflow, restore, security & CLI tests
  live_upstream.rs            # Optional env-gated live UrBackup read-only smoke test
  js/core.test.js             # Zero-dependency Node built-in JS unit test suite
Dockerfile                    # Multi-stage static musl build -> distroless/static
.github/workflows/
  ci.yml                      # Automated Rust + JS tests on push/PR
  docker.yml                  # Automated multi-arch (amd64/arm64) GHCR container build
```

---

## Running Tests

```bash
# Rust unit, upstream API round-trip, HTTPS, CLI, and integration tests
cargo test

# JavaScript unit tests (uses Node's built-in test runner, zero npm packages)
node --test tests/js/core.test.js
```

To run the optional read-only smoke test against a live UrBackup Server:
```bash
URBACKUP_TEST_URL="https://backup.example.com" \
URBACKUP_TEST_USER="admin" \
URBACKUP_TEST_PASS="your-password" \
cargo test --test live_upstream -- --nocapture
```

Both Rust and JavaScript test suites run automatically on every push and pull request via [ci.yml](.github/workflows/ci.yml).

## Documentation
- [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md) — UrBackup 2.5.39 RPC integration details and UI inventory.
- [REQUIREMENTS.md](REQUIREMENTS.md) — Functional, visual, security, and testing specification.

## License
UrDash is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see [LICENSE](LICENSE) for the full text.
