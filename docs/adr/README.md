# Architecture Decision Records

Dmail records significant technical decisions as ADRs. Each record captures the
context, decision, consequences, and alternatives considered. New records are
numbered sequentially and keep their status (`Proposed`, `Accepted`,
`Superseded`, or `Deprecated`).

| ADR | Title | Status |
|---|---|---|
| [0001](0001-stalwart-unmodified-via-jmap.md) | Use Stalwart Community unmodified via its JMAP management API | Accepted |
| [0002](0002-rust-axum-sqlite-sveltekit.md) | Rust/Axum + SQLite control plane with a static SvelteKit client | Accepted |
| [0003](0003-host-side-updater-signed-releases.md) | Host-side updater with signed pinned releases | Accepted |
| [0004](0004-soft-ram-policy-and-benchmark-harness.md) | Soft RAM budgets with a reproducible benchmark harness | Accepted |
| [0005](0005-backups-secret-encryption-and-restore.md) | Separate Stalwart/SQLite backups, encrypted secrets, CLI restore | Accepted |

See [`docs/architecture.md`](../architecture.md) for the resulting system
overview and [`docs/threat-model.md`](../threat-model.md) for security analysis.
