---
plan_id: 2026-12-31-15-51-33_matched-circuits
title: Join two isolated onion circuits
summary: M03a end-to-end client and service rendezvous over in-memory circuits for NET-001, NET-003 and SEC-001.
status: past
created_at: 2026-12-31-15-51-33
---

# Join two isolated onion circuits

M03a end-to-end client and service rendezvous over in-memory circuits for NET-001, NET-003 and SEC-001. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Carry introductions and rendezvous replies through dedicated authenticated relay cells. Keep separate client and service roles and bind to the expected terminal.
- [x] Verify the client proof before installing complementary virtual layers. Close on failed response and reject role reuse.
- [x] Use four synthetic TLS links, inspect relay-visible bytes, prove matching and test rejection. No published descriptors, sockets or public traffic.

[Evidence and limits](../../journal/matched-circuits.md)
