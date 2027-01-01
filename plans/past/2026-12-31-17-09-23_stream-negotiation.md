---
plan_id: 2026-12-31-17-09-23_stream-negotiation
title: Negotiate secured IPFS application streams
summary: M04a, M05b and M08a, SEC-001, INT-001, STO-002 and RES-001. Replace assumed agreement with a bounded native multistream-select and Yamux profile.
status: past
created_at: 2026-12-31-17-09-23
---

# Negotiate secured IPFS application streams

M04a, M05b and M08a, SEC-001, INT-001, STO-002 and RES-001. Replace assumed agreement with a bounded native multistream-select and Yamux profile. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Require exact TLS, multiplexer and application protocol selection. Keep a single authorized data stream and reject other roles and protocols.
- [x] Exercise a block request inside isolated onion and third-party fixtures. Verify independent framing, failure before lookup, resource and cancellation boundaries.
- [x] Run filtered suites, races, coverage and consumer. Document remaining interoperability, stream and transfer limitations.

[Evidence and limits](../../journal/stream-negotiation.md)
