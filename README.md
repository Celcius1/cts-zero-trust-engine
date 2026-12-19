# CTS Zero Trust Engine (ZTE) 🛡️

**A sovereign, air-gappable Layer 7 API gateway, cryptographic endpoint vault, and Server-Driven UI (SDUI) orchestrator.**

Developed by **Cel-Tech-Serv Pty Ltd** (`https://celtechserv.com`).

---

## Architectural Overview

The CTS Zero Trust Engine replaces exposed browser-facing admin surfaces and broad legacy perimeter VPNs with a split-plane cryptographic gateway and an agnostic desktop/mobile rendering architecture:

* **Split-Plane C++20 Gateway (`cts_api`):**
  * **Plane A — Onboarding & Internal Discovery (`BOOTSTRAP_PORT`, default `8088`):** Handles initial Out-of-Box Experience (OOBE) factory handover, allocation-gated client installer downloads (`/download/client`), WireGuard-only mobile keychain pairing (`/enroll/{token}`), and internal single-`curl` API discovery (`/api/discovery`).
  * **Plane B — Mutual TLS 1.3 Gateway (`MTLS_PORT`, default `8443`):** Unexposed on the Docker host and reachable only inside the encrypted WireGuard perimeter. Enforces hardware-pinned ECDSA P-256 client certificates, channel-bound Dual-TTL RAM-only Bearer sessions, sliding-window anti-scraping circuit breakers, scoped statutory Warrant auditing, and a SHA-256 hash-chained PostgreSQL audit ledger.
* **Socket-Isolated WireGuard Perimeter (`cts_vpn`):** Separates unverified onboarding peers (`10.13.14.0/24` Jail subnet) from hardware-enrolled endpoints (`10.13.13.0/24` Trusted subnet), synchronised over an isolated `AF_UNIX` control socket (`wg_guardian.sock`).
* **Privileged Daemon & OSSC Agent (`CTS.ZeroTrust.Daemon`):** Cross-platform background service (`SYSTEM` on Windows, OpenRC `root` daemon on Gentoo/Linux, `launchd` on macOS) managing the AES-256-GCM / DPAPI server-pinned machine vault, least-privilege WireGuard routes, pinned mTLS 1.3 connection pool, and headless Open Source Secure Central (OSSC) CLI adoption.
* **Universal 24-Primitive SDUI Client (`CTS.ZeroTrust.UI`):** Cross-platform C# Avalonia desktop renderer supporting multi-user `.cai` machine vaults, Dual-TTL session countdowns, and multi-monitor tear-off workspace tabs without embedding application business logic on the client.

---

## Querying the Live API & SDUI Blueprint with `curl`

ZTE compiles a self-documenting discovery engine directly into `cts_api`. A single `curl` command outputs the active REST endpoint catalogue, request/response schemas, Traffic Cop proxy headers, `AF_UNIX` app registration JSON contract, `CTS_REGISTER_PLUGIN` C++20 macro spec, and all 24 Master SDUI UI primitives.

> **AI-Assisted & Clean-Room App Development:** Pasting the `format=text` output into a terminal or AI coding session provides the complete integration specification needed to build external `apps/` containers or compiled-in `plugins/` modules without uploading `cts_api` engine source files.

### 1. Plane A Single-`curl` Discovery (WireGuard Workstation or Local Host)

Plane A discovery requires `API_DISCOVERY_ENABLED=true` in `.env` and is restricted to direct local or WireGuard interfaces. Requests arriving through an external reverse proxy (carrying `X-Forwarded-For`, `X-Real-IP`, or `Forwarded` headers) are rejected with `HTTP 403`.

**Human- and AI-readable Developer Blueprint (`text/plain`):**

~~~bash
# From a developer workstation connected to the ZTE WireGuard tunnel:
curl -s "http://172.22.0.10:8088/api/discovery?format=text"

# Directly from the ZTE Docker host:
curl -s "http://127.0.0.1:8088/api/discovery?format=text"
~~~

*(On Windows PowerShell, invoke `curl.exe` explicitly rather than PowerShell's `curl` alias: `curl.exe -s "http://172.22.0.10:8088/api/discovery?format=text"`.)*

**Machine-readable OpenAPI-style JSON Catalogue (`application/json`, default):**

~~~bash
curl -s "http://172.22.0.10:8088/api/discovery"
# Or explicitly:
curl -s "http://172.22.0.10:8088/api/discovery?format=json"
~~~

### 2. Filtering Discovery Output by Subsystem (`source`)

Both `/api/discovery` and `/api/v1/discovery` accept two validated query parameters:

| Parameter | Allowed Values | Default | Description |
| :--- | :--- | :--- | :--- |
| `format` | `json`, `text` | `json` | Selects structured JSON metadata or the formatted plain-text developer blueprint. |
| `source` | `all`, `core`, `plugins`, `apps` | `all` | Filters output to core engine routes, compiled-in C++20 plugins, or active registered app containers. |

Examples:

~~~bash
# Inspect only compiled-in C++20 plugins and their endpoints:
curl -s "http://172.22.0.10:8088/api/discovery?format=text&source=plugins"

# Inspect only currently running external apps/ containers registered on Traffic Cop:
curl -s "http://172.22.0.10:8088/api/discovery?format=json&source=apps"

# Inspect core ZTE endpoints only:
curl -s "http://172.22.0.10:8088/api/discovery?format=text&source=core"
~~~

### 3. Plane B Hardware mTLS 1.3 Discovery (`/api/v1/discovery`)

If Plane A discovery is disabled (`API_DISCOVERY_ENABLED=false`), enrolled desktop and server endpoints can still query the blueprint directly over Plane B using their permanent ECDSA P-256 client certificate (no human Bearer token required):

~~~bash
curl -s \
  --cacert /path/to/ca_cert.pem \
  --cert /path/to/client_cert.pem \
  --key /path/to/client_key.pem \
  "https://172.22.0.10:8443/api/v1/discovery?format=text"
~~~

### 4. Calling Authenticated Plane B Endpoints via `curl`

Every post-login Plane B endpoint binds the issued 64-character hex `Bearer` token cryptographically to the SHA-256 fingerprint of the TLS 1.3 client certificate used during `/api/v1/auth/login`:

~~~bash
# 1. Authenticate over mTLS 1.3 to obtain a channel-bound Dual-TTL Bearer token:
TOKEN=$(curl -s \
  --cacert /path/to/ca_cert.pem \
  --cert /path/to/client_cert.pem \
  --key /path/to/client_key.pem \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"YOUR_PASSWORD"}' \
  "https://172.22.0.10:8443/api/v1/auth/login" | jq -r '.token')

# 2. Query an authenticated core, plugin, or proxied app endpoint:
curl -s \
  --cacert /path/to/ca_cert.pem \
  --cert /path/to/client_cert.pem \
  --key /path/to/client_key.pem \
  -H "Authorization: Bearer ${TOKEN}" \
  "https://172.22.0.10:8443/api/v1/plugins/diag/status"

# Optional: Add 'X-CTS-Silent-Poll: true' for background status polls so the idle TTL timer is not extended.
~~~

---

## Extending the Engine (`apps/` vs. `plugins/`)

ZTE provides two distinct extension mechanisms depending on your deployment and licensing boundary:

1. **External `apps/` Containers (Arm's-Length Process & Licence Boundary):**
   * Run as separate Docker containers attached to `cts_master_network` with `./data/app_ipc:/run/cts_app_ipc` mounted.
   * Register route prefixes and optional `sdui_manifest` layouts dynamically by sending a newline-terminated `register_app` JSON packet to `/run/cts_app_ipc/app_registry.sock`.
   * Receive verified upstream HTTP requests from Traffic Cop with `X-CTS-User`, `X-CTS-User-Id`, `X-CTS-Role`, `X-CTS-Device-Type`, and (when active) `X-CTS-Warrant-Ref` headers.
   * Automatically health-checked on `{health_endpoint}` and evicted cleanly from active routing if unresponsive.
2. **Compiled-In `plugins/*.cpp` Modules (Native Plane B C++20 Endpoints):**
   * Drop `.cpp` files into the top-level `plugins/` directory using `CTS_REGISTER_PLUGIN(...)` from `plugin_api.hpp`.
   * Automatically discovered by CMake at build time, validated against CWE-20 path rules, RBAC-enforced, and listed in `/api/discovery`.

---

## Client & Headless OSSC Daemon Modes

* **Allocation-Gated Installer Staging:** Stage `CTS_Installer.exe` (Windows) and `cts-zte-linux-x64.tar.gz` (Linux) inside `./downloads/` on the host. Plane A serves `/download/client` (`?platform=win|linux`) only while an unconsumed operator onboarding allocation is active in PostgreSQL, returning `HTTP 403` at all other times.
* **Headless Server / OSSC CLI (`cts-zte-ctl`):**
  ~~~bash
  # Inspect daemon IPC health, WireGuard tunnel state, Root CA pin, and OSSC status:
  sudo cts-zte-ctl --status

  # Adopt a Schema v3 .cai file on a headless server (auto-scrubs .cai on completion):
  sudo cts-zte-ctl --adopt-cai /path/to/endpoint.cai --name "Server-Node-01"
  ~~~

---

## Licence & Attribution

Copyright (C) 2026 **Cel-Tech-Serv Pty Ltd**.

This project is licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**. Attribution to **Cel-Tech-Serv Pty Ltd** must be preserved in redistributions and derivative works in accordance with AGPLv3 Section 7. See `LICENSE` for full terms.