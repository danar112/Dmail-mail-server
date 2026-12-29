# ADR 0001: Use Stalwart Community unmodified via its JMAP management API

- **Status:** Accepted
- **Date:** 2026-12-29

## Context

Dmail needs a reliable mail engine for SMTP, IMAP, POP3, JMAP, Sieve, spam
filtering, DKIM/DNS, and delivery. Building those protocols in Dmail would
duplicate a large, security-sensitive upstream project and slow down the
product. Directly modifying Stalwart or reading/writing its database would
make upgrades fragile and split the source of truth.

## Decision

Run **Stalwart Community Edition** as an unmodified pinned container
(`stalwartlabs/stalwart:v1.3.2`). All Dmail interactions with Stalwart use its
official JMAP management API or mailbox JMAP API. Dmail stores only panel data
and configuration in its own SQLite database; it never reads or writes
Stalwart's database directly.

Dmail owns the user-facing control plane (admin/webmail UI, setup, backups,
notifications, update orchestration) and delegates mail storage, authentication
verification, filtering, and delivery to Stalwart.

## Consequences

- Positive: upstream mail protocol/security work can be consumed by bumping the
  pinned Stalwart image; Dmail stays small and auditable; no fork drift.
- Positive: mailbox isolation and protocol behavior stay consistent with
  Stalwart's own JMAP/SMTP/IMAP clients.
- Negative: Dmail's capabilities are bounded by Stalwart's Community API;
  unsupported features must be documented as gaps or implemented only in
  webmail where appropriate.
- Negative: Stalwart upgrades are deliberate and may require manifest
  compatibility/compose updates rather than happening transparently.
- Stalwart is AGPL-3.0; Dmail is a separate MIT-licensed service and documents
  the dependency in `NOTICE` and `README.md`.

## Alternatives considered

- **Fork or patch Stalwart:** rejected due to maintenance/upgrade burden and
  license/security implications.
- **Read/modify Stalwart database directly:** rejected; bypasses API invariants
  and makes migrations unsafe across versions.
- **Build a mail engine from scratch:** rejected as far out of scope and risky.
