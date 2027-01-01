---
plan_id: 2026-12-31-16-22-42_authenticated-block
title: Require mutual IPFS peer proof on the isolated block circuit
summary: M04a and M05b partial for NET-002, NET-003, SEC-001, SEC-002 and STO-002.
status: past
created_at: 2026-12-31-16-22-42
---

# Require mutual IPFS peer proof on the isolated block circuit

M04a and M05b partial for NET-002, NET-003, SEC-001, SEC-002 and STO-002. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Separate the shared TLS implementation from local device storage so the onion block endpoint can enforce it. Use only a joined circuit and the fixed empty-address virtual port.
- [x] Run a bounded mutual handshake before the request and grant lookup. Remove the unauthenticated block stream and retain a separate directory-only operation.
- [x] Test wrong peers, wrong ports, cancellation, interruption and retry with synthetic isolated credentials. Retain live network and native negotiation gates.

[Evidence and limits](../../journal/authenticated-block.md)
