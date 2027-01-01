---
plan_id: 2026-12-31-15-59-55_service-descriptor
title: Verify a signed encrypted service descriptor
summary: M03a first offline public v3 service descriptor profile under NET-001, SEC-001 and RES-001.
status: past
created_at: 2026-12-31-15-59-55
---

# Verify a signed encrypted service descriptor

M03a first offline public v3 service descriptor profile under NET-001, SEC-001 and RES-001. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Encode and verify one introduction with period, descriptor and introduction certificate bindings. Use both authenticated layers, fresh salts, padding and a bounded signed envelope.
- [x] Reject altered signatures, ciphertext, claims, relay mismatches, replay and stale credentials. Pass only a verified offer to the four-circuit test.
- [x] Run independent layer vectors, race, minimum Go, socket-denied tests and full Bootstrap. Document interoperability limits.

[Evidence and limits](../../journal/service-descriptor.md)
