---
plan_id: 2026-12-31-15-16-11_authority-relays
title: Authenticate authority certificates and relay references
summary: M03a verifies synthetic authority certificates before parsing a signed microdescriptor relay set.
status: past
created_at: 2026-12-31-15-16-11
---

# Authenticate authority certificates and relay references

M03a verifies synthetic authority certificates before parsing a signed microdescriptor relay set. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] SEC-001. Check pinned identities, cross signatures, certificate rotation and failure cases. No document can add an authority.
- [x] NET-001, RES-001. Extract bounded, sorted relay references after verification. Reject malformed or substituted data and expose no connection capability.
- [x] TST-002. Run bootstrap and compatibility checks, document unsupported paths and publish verified work.

[Evidence and limits](../../journal/authority-relays.md)
