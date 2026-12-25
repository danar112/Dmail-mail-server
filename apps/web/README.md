# Dmail web client

SvelteKit + TypeScript + Tailwind CSS frontend for Dmail Mail Server. The production build is a static SPA (`build/`) that will be embedded into and served by the Rust server.

## Development

From the repository root:

```bash
# Terminal 1: Rust API on http://127.0.0.1:8080
cargo run -p dmail-server

# Terminal 2: SvelteKit dev server with /healthz and /api proxied to the Rust API
cd apps/web
npm install
npm run dev
```

## Checks

```bash
cd apps/web
npm run check
npm run build
```

The build output is written to `apps/web/build/` and is not committed. The SvelteKit fallback entry is `200.html`.
