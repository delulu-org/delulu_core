# delulu_core

Embeddable Rust streaming engine, local HTTP/WebSocket API, SQLite persistence, and addon orchestrator for **Delulu**.

## Overview

`delulu_core` is a library crate (`crates/core`) designed to be embedded in-process by host shells (`delulu_shell_lib` on Desktop and Mobile).

- **Local HTTP/WS Server:** Axum-based loopback API (`127.0.0.1`) gated by an ephemeral per-boot bearer token.
- **Addon Orchestrator:** Supports `local` (Ed25519-signed native binaries), `http`, `js` (QuickJS sandbox), and `stremio` addons, plus user-installable HTTPS `catalog.json` sources.
- **Media & Torrent Engine:** Built-in `librqbit` streaming engine, proxy, cache, and SQLite persistence (`rusqlite`).
- **Cloud Sync:** Optional Supabase Auth + profile/library sync.

## Configuration

Copy `.env.local.example` to `.env.local` and fill in your values (never commit `.env.local`):

- `DELULU_OFFICIAL_PUBKEY` — Ed25519 public key (required for release builds).
- `DELULU_SUPABASE_URL` / `DELULU_SUPABASE_ANON_KEY` — Optional cloud sync credentials.
- `DELULU_SENTRY_DSN` — Optional Sentry DSN.

## Testing

```bash
cargo test -p delulu_core
```

## License

Licensed under the [GNU General Public License v3.0](LICENSE).
