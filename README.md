# delulu_core

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021-orange.svg)](https://www.rust-lang.org/)

Embeddable media engine, local HTTP/WebSocket API, SQLite storage, and add-on platform for **Delulu**.

## Overview

`delulu_core` is the headless engine behind Delulu. It exposes a loopback-only REST + WebSocket API (`127.0.0.1`) that lets a host application discover content through add-ons, resolve and deliver streams, manage add-ons, and keep per-profile libraries — all from a single embedded library.

It is designed to be embedded in-process by host shells such as `delulu_shell_lib` (Desktop via Tauri, Mobile via JNI). Hosts own process-level concerns (environment loading, logging, OS key stores, windowing); the core only receives a fully-populated `Config` and never reads process-global state directly.

## Features

- **Local API Server** — Axum-based HTTP + WebSocket server bound to `127.0.0.1` (default port `27650`, automatically scanning up to 100 neighbouring ports if busy). Authenticated with an ephemeral per-boot bearer token.
- **Content Resolution** — Resolves streams, metadata, trailers, ratings, and subtitles from enabled add-ons. Streams and subtitles are delivered over Server-Sent Events (SSE); metadata is enriched and cached locally.
- **On-Demand Stream Proxy** — Lazily proxies upstream media through unguessable capability URLs, with header rewriting and range-request support so native players can seek.
- **Peer-to-Peer Streaming** — Built-in on-demand delivery for magnet links and torrent files with byte-range reads, DHT and tracker discovery, and disk-aware caching. Engine settings stay local to the device and are never synced.
- **Add-on Platform** — Extensible add-on system supporting four add-on types: `local` (Ed25519-signed native processes), `http` (remote services), `js` (QuickJS sandbox), and `stremio` (Stremio-compatible add-ons). Includes install/uninstall, capability extraction, enable state, API-key storage, health checks, and browsable add-on catalog sources.
- **Accounts & Profiles** — Local accounts with multiple profiles and PIN protection, or optional cloud accounts via Supabase (GoTrue + PKCE OAuth deep-link callbacks, persisted and auto-refreshed sessions). Per-profile preferences, continue watching, watch history, watchlist, favorites, and a unified library view.
- **Security by Default** — Loopback-only binding, DNS-rebinding/Host guard, Origin allowlist, CORS allowlist, constant-time bearer comparison, SSRF-protected outbound HTTP policy, and AES-256-GCM encryption for stored add-on API keys.
- **Embeddable Runtime** — `runtime::Core::bind(config)` wires the object graph and binds the listener; `Core::serve(shutdown)` serves HTTP + WebSocket traffic until shutdown.

## Architecture

The workspace contains a single library crate at `crates/core`:

| Module | Responsibility |
| --- | --- |
| `addons/` | Add-on manifests, installers, the add-on catalog, visibility rules, and runtimes for `local`, `http`, `js`, and `stremio` add-ons. |
| `auth/` | Supabase GoTrue client, PKCE challenge/state generation, cloud session model, and auth store. |
| `config.rs` | Host-supplied `Config`, bind specification, endpoint tracking, bearer-token generation/verification, host capabilities, and local add-on trust root. |
| `database/` | SQLite connection pool and migrations, repository traits/implementations, in-memory profile session store, and file storage manager. |
| `net/` | `OutboundPolicy` and SSRF-safe HTTP helpers (URL validation, DNS checks, body/size limits, redirect policy). |
| `orchestrator/` | Content resolution pipeline: streams, metadata, subtitles, response caching, and unified view models. |
| `runtime/` | Host-neutral bootstrap: assembles `AppState`, binds the listener, spawns background maintenance tasks, and serves the router. |
| `security/` | AES-256-GCM API-key vault, PIN brute-force guard, and key/credential store abstractions. |
| `server/` | Axum router, security middleware, client-side handlers, profile handlers, cloud-auth handlers, realtime WebSocket hub, and local stream proxy. |
| `torrent/` | Peer-to-peer streaming engine, sessions, byte-range handlers, port mapping, and device-local settings. |

Requests flow through the core in one direction: hosts call the HTTP/WS API → handlers validate identity (bearer token + profile session) → repositories persist state in SQLite → the content pipeline queries enabled add-ons and returns streams, metadata, or playable URLs.

## Requirements

- **Rust** stable toolchain, edition 2021
- **Cargo** with Git access (the `dad-local-core` dependency is fetched from GitHub)
- No external database or system libraries — SQLite is compiled in via `rusqlite`'s bundled feature

## Getting Started

### Build

```bash
cargo build -p delulu_core
```

### Test

```bash
cargo test -p delulu_core
```

### Configuration

For local development, copy `.env.local.example` to `.env.local` and fill in the values you need. Never commit `.env.local`.

| Variable | Required | Description |
| --- | --- | --- |
| `DELULU_OFFICIAL_PUBKEY` | Release builds | Ed25519 public key (hex, 32 bytes) used to verify signed local add-on manifests. Must be present in the build environment for release builds; `build.rs` panics if it is missing. Debug builds also accept the value from `.env.local`. |
| `DELULU_SUPABASE_URL` | Optional | Supabase project URL for cloud accounts. Leave empty for local-only mode. |
| `DELULU_SUPABASE_ANON_KEY` | Optional | Supabase public anon key. Safe to embed; Row Level Security is the security boundary. |
| `DELULU_SENTRY_DSN` | Optional | Error-monitoring DSN consumed by host shells (the core crate itself does not initialise Sentry). |

`crates/core/build.rs` reads process environment variables first, then `.env.local` files (in the crate directory, the repo root, and the parent directory), and injects the resolved values at compile time. Resolution differs for the pinned key:

- **Debug builds:** `DELULU_OFFICIAL_PUBKEY` can come from the environment or `.env.local`.
- **Release builds:** `DELULU_OFFICIAL_PUBKEY` must be exported in the actual build environment (shell or CI). `.env.local` is intentionally ignored for this key in release, and the build fails with an explicit panic if it is unset. Supabase values may still come from `.env.local`.

When building the desktop app (`delulu_desktop`) in release mode, export the key before invoking Tauri. PowerShell:

```powershell
$env:DELULU_OFFICIAL_PUBKEY = (Get-Content ..\delulu_core\.env.local | Select-String '^DELULU_OFFICIAL_PUBKEY=').ToString().Split('=', 2)[1].Trim()
npm run tauri build
```

Or in bash:

```bash
export DELULU_OFFICIAL_PUBKEY="$(grep '^DELULU_OFFICIAL_PUBKEY=' ../delulu_core/.env.local | cut -d= -f2-)"
npm run tauri build
```

## Embedding

Hosts construct a `Config`, start the core, and read back the bound address and bearer token before exposing the API:

```rust
use std::sync::Arc;
use delulu_core::config::Config;
use delulu_core::runtime::Core;

// The host supplies configuration, key stores, capabilities, and origin allowlists.
let core = Core::bind(Arc::new(config)).await?;
let ready = core.ready(); // bound SocketAddr, AppMode, and bearer token

// Serve until the host asks the core to stop.
core.serve(shutdown_signal).await?;
```

### API basics

```bash
# Unauthenticated health probe
curl http://127.0.0.1:27650/api/v1/health

# Authenticated request — token is issued per boot by the host
curl -H "Authorization: Bearer <token>" http://127.0.0.1:27650/api/v1/addons
```

- All routes are versioned under `/api/v1`.
- `GET /api/v1/health` is always open; every other non-media route requires `Authorization: Bearer <token>`.
- Profile-scoped routes require a profile session token via `X-Profile-Token`.
- Media capability routes (`/api/v1/stream/proxy/...`, `/api/v1/stream/torrent/...`, `/stream/...`) carry an unguessable token in the path so native video players can stream without extra headers.
- The WebSocket endpoint (`/api/v1/ws`) accepts tokens through `Sec-WebSocket-Protocol` (`bearer.<token>`, `profile.<token>`) and pushes realtime events such as streaming telemetry.

## API Surface

| Area | Representative routes |
| --- | --- |
| Health | `GET /api/v1/health` |
| Add-on Catalog | `GET /api/v1/catalog`, `POST /api/v1/catalog/refresh`, `GET/POST/DELETE /api/v1/catalog/sources` |
| Add-ons | `GET /api/v1/addons`, `POST /api/v1/addons/{type}`, `DELETE/PATCH /api/v1/addons/{type}/{id}`, `.../health`, `PUT /api/v1/addons/{type}/{id}/api-key` |
| Content resolution | `GET /api/v1/streams/{media_type}/{tmdb_id}` (SSE), `GET /api/v1/subtitles/{media_type}/{tmdb_id}` (SSE), `POST /api/v1/meta/trailers`, `POST /api/v1/meta/ratings` |
| Stream proxy | `GET /api/v1/stream/proxy/{token}[/{*subpath}]` |
| P2P streaming | `GET /api/v1/stream/torrent/{info_hash}[/{file_idx}]`, `.../stats`, alias `/stream/{info_hash}/{file_idx}` |
| Continue watching | `GET/PUT /api/v1/continue-watching`, `GET/DELETE /api/v1/continue-watching/{media_type}/{tmdb_id}` |
| Library | `GET /api/v1/library`, `GET /api/v1/library/ids`, watchlist / favorites / watched `/api/v1/...` resources, `POST /api/v1/watched/mutate` |
| Account & auth | `GET/PATCH/DELETE /api/v1/account`, `POST /api/v1/auth/local`, `POST /api/v1/auth/logout`, `POST /api/v1/auth/cloud/{signup,login,callback,refresh}`, `GET /api/v1/auth/cloud/oauth/{provider}` |
| Profiles | `GET/POST /api/v1/profiles`, `POST /api/v1/profiles/setup`, `POST /api/v1/profiles/{id}/select`, `POST /api/v1/profiles/{id}/release`, `POST /api/v1/profiles/{id}/pin` |
| Preferences | `GET/PATCH /api/v1/profile/preferences` |
| Engine | `GET/PATCH /api/v1/engine/settings`, `POST /api/v1/engine/cache/clear` |
| Realtime | `GET /api/v1/ws` (WebSocket) |

Errors use a single JSON envelope with consistent status codes; unknown routes and unsupported methods return the same envelope.

> **A note on "catalog":** the `/api/v1/catalog` endpoints refer to the **add-on catalog** — the browsable directory of installable add-ons and the HTTPS sources they come from — not to a movie/TV media catalog. Media catalogs are served by add-ons themselves.

## Add-on System

Every add-on is identified by the composite key `(addon_type, addon_id)`.

| Type | Runtime | Trust model |
| --- | --- | --- |
| `local` | Native child process over RPC (`dad-local-core`) | Signed manifest verified with Ed25519; only available when the host enables `local_addons` (desktop hosts). |
| `http` | Remote HTTP service implementing the Delulu add-on protocol | Not signed; reached through the SSRF-protected outbound layer. |
| `js` | QuickJS sandbox with bridged `fetch`, `crypto`, `DOM`, timers, and URL polyfills | Runs inside the in-process sandbox. |
| `stremio` | Bridge to Stremio add-on manifests/resources | Translates Stremio catalog, meta, and stream endpoints. |

Add-on catalog sources are user-installable HTTPS `catalog.json` endpoints (up to 200 entries per catalog). The catalog is re-synced hourly by a background task and can be refreshed manually. Each catalog lists installable add-ons; it is not a media catalog.

## Security Model

- **Loopback only:** the listener never binds a routable address, and the `Host` header must match the bound loopback address and port.
- **Fail closed:** a core without a configured bearer token rejects every authenticated request. Token comparison is constant-time.
- **Origin & CORS allowlists:** requests from unknown web origins are rejected, blocking drive-by access from browsers.
- **SSRF protection:** outbound requests pass through `OutboundPolicy`, which rejects private, loopback, link-local, CGNAT, multicast, and cloud-metadata destinations after DNS resolution by default, and caps download sizes.
- **Local add-on trust:** release builds verify local add-on manifests against the Ed25519 key compiled in at build time; debug-only overrides never apply to shipped binaries.
- **Secrets at rest:** add-on API keys are encrypted with AES-256-GCM using a master key from the host-provided key store; the vault records a key fingerprint and reports rotations.
- **PIN lockout:** profile PIN verification is guarded per profile — after repeated failures the profile is locked temporarily.

## Testing

The crate ships a broad integration suite plus inline unit tests covering REST contracts, security middleware, transport/SSRF guards, add-on lifecycles (HTTP, JS runtime, local process, Stremio), cloud auth, content resolution, stream proxying, P2P range delivery, realtime WebSocket behaviour, database migrations, and profile/library logic.

```bash
cargo test -p delulu_core
```

A test-only fixture binary (`delulu_fake_addon`) is compiled for the local add-on integration tests; it is not part of any shipped application.

## Project Structure

```text
delulu_core/
├── Cargo.toml                  # Workspace manifest
├── .env.local.example          # Documented configuration variables
├── crates/core/
│   ├── Cargo.toml              # Library crate + test fixture binary
│   ├── build.rs                # Compile-time config injection
│   ├── src/                    # Library source (modules listed above)
│   └── tests/                  # Integration test suites and fixtures
└── LICENSE                     # GNU General Public License v3.0
```

## Related Projects

- [`delulu_shell_lib`](../delulu_shell_lib) — shared multiplatform Rust runtime, `libmpv` player engine, and TypeScript bindings
- `delulu_desktop` — Tauri desktop client
- `delulu_mobile` — mobile client

## Links

- Website: [delusion.tech](https://delusion.tech)
- Organization: [github.com/delulu-org](https://github.com/delulu-org)
- Repository: [github.com/delulu-org/delulu_core](https://github.com/delulu-org/delulu_core)

## License

Licensed under the [GNU General Public License v3.0](LICENSE).
