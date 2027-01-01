---
plan_id: 2026-12-31-16-09-10_descriptor-transfer
title: Transfer signed onion descriptors on dedicated isolated circuits
summary: M03a, NET-001, NET-002, NET-003 and SEC-001. Connect placement and descriptor work to a bounded Tor directory stream.
status: past
created_at: 2026-12-31-16-09-10
---

# Transfer signed onion descriptors on dedicated isolated circuits

M03a, NET-001, NET-002, NET-003 and SEC-001. Connect placement and descriptor work to a bounded Tor directory stream. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Restrict each dedicated circuit to a single directory request with no caller-selected URL, proxy or Internet destination.
- [x] Verify the downloaded descriptor before it supplies a service introduction. Check interruption, malformed replies and role restrictions.
- [x] Exercise simulated publication and retrieval before the rendezvous. Keep independent and live verification pending.

[Evidence and limits](../../journal/descriptor-transfer.md)
