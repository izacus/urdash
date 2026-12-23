# UrDash — Modern External Web UI for UrBackup Server

A fast, single-binary, responsive external web UI for **UrBackup Server (tested on 2.5.39)** built in Rust (`axum` + `askama` + `reqwest`/`rustls` + `rust-embed`) with zero Node/npm runtime or build dependencies.

## Features
- **Single Standalone Binary**: All HTML templates, CSS, and JavaScript are compiled directly into the executable.
- **Native HTTPS Out of the Box**: Automatically generates a self-signed X.509 certificate in pure Rust (`rcgen` + `rustls`, HTTP/1.1 & HTTP/2) so credentials are never sent in cleartext.
- **Persistent `HttpOnly` Sessions**: Implements UrBackup's challenge-response auth (`a=salt` → MD5 + PBKDF2-HMAC-SHA256 → `a=login`) and mirrors UrBackup's 30-minute sliding idle session timeout so page reloads don't drop your session.
- **Version-Isolated Upstream API**: Server RPC logic lives behind the `UrBackupApi` trait (`src/api/mod.rs`) with versioned implementations (`src/api/v2_5/`), making future UrBackup server versions easy to add cleanly.
- **Vantage-Inspired UI with UrBackup Brand Palette**: Native modern CSS (Light / Dark / Auto before first paint), collapsible sidebar, `Ctrl + K` quick-jump palette, unified Client Detail hub, Add Client installer URL generator, in-place Log Inspector, per-client 14-day storage sparklines, and scalable 3-tier Settings (`Server`, `Groups`, `Clients`) with interactive Override/Reset toggles.
- **Stateless Mock Mode**: Run without `URBACKUP_URL` to preview and test the full UI offline.

---

## Quick Start

### Build
```powershell
cargo build --release
```

### Run in Mock Mode (Default)
```powershell
.\target\release\urdash.exe
# Listening on https://127.0.0.1:3000 (self-signed TLS)
```

### Run Against a Live UrBackup Server
**PowerShell (Windows):**
```powershell
$env:URBACKUP_URL = "https://backup.example.com"
$env:URDASH_BIND = "0.0.0.0:3000"
$env:URDASH_TLS_HOSTS = "urdash.lan,192.168.1.10"
.\target\release\urdash.exe
```

**Bash (Linux / macOS):**
```bash
URBACKUP_URL="https://backup.example.com" \
URDASH_BIND="0.0.0.0:3000" \
URDASH_TLS_HOSTS="urdash.lan,192.168.1.10" \
./target/release/urdash
```

Then open `https://<host>:3443/login` (or `http://<host>:3000/login`) and sign in with your UrBackup credentials.

### Run with Docker
```bash
docker run -d --name urdash \
  -p 3000:3000 \
  -p 3443:3443 \
  -e URBACKUP_URL="https://backup.example.com" \
  -e URDASH_TLS_HOSTS="urdash.lan,192.168.1.10" \
  ghcr.io/<owner>/urdash:latest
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
| `URDASH_BIND` | `-b`, `--bind <ADDR>` | `127.0.0.1:3000` | HTTP listen address and port. |
| `URDASH_HTTPS_BIND` | `--https-bind <ADDR>` | `127.0.0.1:3443` | HTTPS listen address and port (served simultaneously with HTTP using an auto-generated self-signed cert; set to `off` to disable). |
| `URDASH_TLS_DISABLE` | `--tls-disable[=BOOL]` | `false` | Disable the HTTPS listener completely. |
| `URDASH_TLS_HOSTS` | `--tls-hosts <HOSTS>` | `localhost,127.0.0.1,::1` | Comma-separated extra hostnames or IP addresses added as SANs to the auto-generated self-signed TLS certificate. |
| `URDASH_SESSION_IDLE_SECS` | `--session-idle-secs <SEC>` | `1800` | Sliding idle session timeout in seconds (minimum `60`). Defaults to 30 minutes to mirror UrBackup Server's upstream session lifetime. |
| `URBACKUP_URL` | `-u`, `--urbackup-url <URL>` | *(unset)* | Base URL of the upstream UrBackup Server (e.g. `https://backup.virag.si` or `http://127.0.0.1:55414`). When unset, UrDash runs in stateless read-only mock mode. |
| `URBACKUP_INSECURE_TLS` | `--insecure-tls[=BOOL]` | `false` | Disable HTTPS certificate verification when connecting to the upstream UrBackup Server (e.g. self-signed upstream certificates). Strict TLS verification is enabled by default. |

---

## Project Structure

```text
src/
  main.rs                 # Axum router, views, security headers, CSRF guard, CLI config
  models.rs               # Shared domain models
  mock.rs                 # Stateless read-only mock dataset
  session.rs              # HttpOnly cookie store with sliding idle TTL
  tls.rs                  # Self-signed HTTPS server (rcgen + tokio-rustls)
  api/
    mod.rs                # Version-agnostic UrBackupApi trait & factory
    v2_5/
      auth.rs             # UrBackup 2.5.x salt -> MD5/PBKDF2-SHA256 -> login handshake
      dto.rs              # 2.5.x raw JSON DTOs & payload normalizers
      client.rs           # Reqwest HTTP RPC client implementing UrBackupApi
templates/                # Askama HTML templates & partials
static/
  css/vantage.css         # Native CSS design system (UrBackup brand palette)
  js/core.js              # Pure, DOM-free testable UI logic
  js/app.js               # Thin DOM event wiring
tests/js/core.test.js     # Zero-dependency Node built-in JS test suite
```

---

## Running Tests

```powershell
# Rust unit, upstream API round-trip, HTTPS, and HTTP security tests
cargo test

# JavaScript edge-case tests (uses Node's built-in test runner, zero npm packages)
node --test tests/js/core.test.js
```

## Documentation
- [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md) — UrBackup 2.5.39 RPC integration details and UI inventory.
- [REQUIREMENTS.md](REQUIREMENTS.md) — Functional, visual, security, and testing specification.
