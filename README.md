# UrDash — Modern External Web UI for UrBackup Server

A fast, single-binary, responsive external web UI for **UrBackup Server (tested on 2.5.39)** built in Rust (`axum` + `askama` + `reqwest`/`rustls` + `rust-embed`) with zero Node/npm runtime or build dependencies.

![UrDash Dashboard](docs/screenshot-dashboard.png)

## Features
- Single Rust binary (~10 MB multi-arch `amd64`/`arm64` distroless Docker image, zero runtime dependencies)
- HTTP (`:3000`) and self-signed HTTPS (`:3443`) served simultaneously
- Persistent `HttpOnly` sessions using UrBackup's challenge-response auth (30-min sliding idle TTL)
- Live Dashboard & Activities auto-refresh (1s while jobs run, 3s when idle) with client indexing indicators
- Bulk and per-client file/image backups, job stop, snapshot browser/delete, file/folder restore, and proxied `.ZIP` downloads
- In-place Log Inspector, per-client 14-day storage sparklines, and 3-tier Settings (`Server`, `Groups`, `Clients`)
- Responsive Light / Dark / Auto UI with `Ctrl + K` quick jump and locale-aware dates
- Stateless offline mock mode when `URDASH_URBACKUP_URL` is unset

---

## Quick Start

### Build from Source
```bash
cargo build --release
```

### Run in Mock Mode
```bash
./target/release/urdash --bind 127.0.0.1:3000 --https-bind 127.0.0.1:3443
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
$env:URDASH_URBACKUP_URL = "https://backup.example.com"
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
  -e URDASH_URBACKUP_URL="https://backup.example.com" \
  -e URDASH_TLS_HOSTS="urdash.lan,192.168.1.10" \
  ghcr.io/izacus/urdash:latest
```

**Docker Compose:**
```yaml
services:
  urdash:
    image: ghcr.io/izacus/urdash:latest
    restart: unless-stopped
    ports:
      - "3000:3000"
      - "3443:3443"
    environment:
      URDASH_URBACKUP_URL: "https://backup.example.com"
      URDASH_TLS_HOSTS: "urdash.lan,192.168.1.10"
      # URDASH_INSECURE_TLS: "true" # if upstream uses a self-signed cert
```

Or build locally:
```bash
docker build -t urdash .
docker run --rm -p 3000:3000 -p 3443:3443 -e URDASH_URBACKUP_URL="https://backup.example.com" urdash
```

---

## Configuration (Environment Variables & CLI Flags)

Every environment variable can also be passed as a CLI flag (CLI flags take precedence over environment variables; run `urdash --help` for full usage). Omitting either bind disables that protocol; omitting both prints a warning and exits.

| Environment Variable | CLI Flag | Default | Description |
| --- | --- | --- | --- |
| `URDASH_BIND` | `-b`, `--bind <ADDR>` | *(unset; `0.0.0.0:3000` in Docker)* | HTTP listen address and port (unset or `off` to disable HTTP). |
| `URDASH_HTTPS_BIND` | `--https-bind <ADDR>` | *(unset; `0.0.0.0:3443` in Docker)* | HTTPS listen address and port with auto-generated self-signed cert (unset or `off` to disable HTTPS). |
| `URDASH_TLS_DISABLE` | `--tls-disable[=BOOL]` | `false` | Disable the HTTPS listener completely. |
| `URDASH_TLS_HOSTS` | `--tls-hosts <HOSTS>` | `localhost,127.0.0.1,::1` | Comma-separated extra hostnames or IP addresses added as SANs to the auto-generated self-signed TLS certificate. |
| `URDASH_SESSION_IDLE_SECS` | `--session-idle-secs <SEC>` | `1800` | Sliding idle session timeout in seconds (minimum `60`). Defaults to 30 minutes to mirror UrBackup Server's upstream session lifetime. |
| `URDASH_URBACKUP_URL` | `-u`, `--urbackup-url <URL>` | *(unset)* | Base URL of the upstream UrBackup Server (e.g. `https://backup.example.com` or `http://127.0.0.1:55414`). When unset, UrDash runs in stateless read-only mock mode. |
| `URDASH_INSECURE_TLS` | `--insecure-tls[=BOOL]` | `false` | Disable HTTPS certificate verification when connecting to the upstream UrBackup Server (e.g. self-signed upstream certificates). Strict TLS verification is enabled by default. |
| `URDASH_LOG` | `-l`, `--log-level <LEVEL>` | `info` | Log verbosity (`off`, `error`, `warn`, `info`, `debug`, `trace`). At `warn`/`error`, upstream HTTP status, final URL, content-type, and body snippets are logged. |
| `URDASH_TRUSTED_PROXIES` | `--trusted-proxies <CIDRS>` | *(unset)* | Comma-separated proxy IPs/CIDRs (e.g. `127.0.0.1,172.16.0.0/12`). `X-Forwarded-Proto` and `X-Forwarded-Host` are only honored from matching peers (all other peers are still served normally with forwarded headers ignored). |
| — | `-h`, `--help` | — | Print CLI usage and exit. |
| — | `-V`, `--version` | — | Print version and exit. |

---

## Project Structure

```text
src/
  lib.rs                      # Crate module exports
  main.rs                     # Entrypoint serving HTTP + self-signed HTTPS
  config.rs                   # Environment variable & CLI flag parser
  logging.rs                  # Structured logger (URDASH_LOG / --log-level)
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
Dockerfile                    # Multi-stage static musl build -> distroless/static (local builds)
Dockerfile.prebuilt           # Packages prebuilt CI static binaries into distroless/static
.github/workflows/
  build.yml                   # Single pipeline: tests -> native amd64/arm64 builds -> Docker & Release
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
URDASH_TEST_URL="https://backup.example.com" \
URDASH_TEST_USER="admin" \
URDASH_TEST_PASS="your-password" \
cargo test --test live_upstream -- --nocapture
```

Both Rust and JavaScript test suites, multi-arch static binary builds, Docker images, and GitHub Releases run from a single workflow in [build.yml](.github/workflows/build.yml).

## Documentation
- [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md) — UrBackup 2.5.39 RPC integration details and UI inventory.
- [REQUIREMENTS.md](REQUIREMENTS.md) — Functional, visual, security, and testing specification.

## License
UrDash is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see [LICENSE](LICENSE) for the full text.
