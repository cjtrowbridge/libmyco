---
plan_id: 2026-12-31-17-31-22_introduction-binding
title: Resolve signed service introductions against the live snapshot
summary: M03a, NET-001 and SEC-001. Require signed directory agreement before accepting a descriptor-selected relay in memory.
status: past
created_at: 2026-12-31-17-31-22
---

# Resolve signed service introductions against the live snapshot

M03a, NET-001 and SEC-001. Require signed directory agreement before accepting a descriptor-selected relay in memory. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Extract one authenticated introduction identity and bind its address, identity and keys to a current eligible relay.
- [x] Use the resolved index in the isolated reader. Reject expired, substituted or absent entries before returning any offer.
- [x] Run circuit, negative, bootstrap and minimum Go checks without sockets.

[Evidence and limits](../../journal/introduction-binding.md)
