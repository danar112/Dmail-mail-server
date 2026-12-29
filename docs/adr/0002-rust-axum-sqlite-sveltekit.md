# ADR 0002: Rust/Axum + SQLite control plane with a static SvelteKit client

- **Status:** Accepted
- **Date:** 2026-12-29

## Context

Dmail needs a compact, memory-conscious server and web UI that can run beside
Stalwart on a small VPS. The system needs strong input validation, predictable
resource use, encrypted secrets, background schedulers, and a modern
accessible frontend without adding a separate database or Node.js runtime
container.

## Decision

Implement the control plane in **Rust** with **Axum**, **Tokio**, **SQLx** and
**SQLite** (WAL mode, embedded migrations). Build the web client with
**SvelteKit**, TypeScript, Tailwind CSS, and SVG icons, compiled with
`@sveltejs/adapter-static` to static files served by the Rust server.

Store panel state and encrypted secrets in SQLite. Use Argon2id for passwords,
ChaCha20-Poly1305 with `DMAIL_MASTER_KEY` for stored secrets, and
random hashed tokens for sessions. Keep the production container to two
processes at the Compose level (`stalwart` and `dmail`) and no Node runtime.

## Consequences

- Positive: small runtime image, no extra SQL/Redis/Node containers, strong
  compile-time validation, straightforward static SPA deployment.
- Positive: SQLite backups are a simple `VACUUM INTO` snapshot and panel data
  is independent from Stalwart's data store.
- Negative: SQLite is single-host (no HA/clustering), which matches the
  single-VPS product scope.
- Negative: background work shares the API process; schedulers must be
  lightweight, bounded, and single-flight where needed.
- Negative: static SPA requires same-origin API routing through the reverse
  proxy and careful CSRF/session handling.

## Alternatives considered

- **Node.js/Next.js full-stack:** rejected for runtime memory footprint and
  extra container surface.
- **Go/Python backend:** rejected in favor of Rust's memory profile and type
  safety; no strong reason to split languages.
- **PostgreSQL/Redis:** rejected to keep the default stack minimal; the data
  model is small and single-node.
