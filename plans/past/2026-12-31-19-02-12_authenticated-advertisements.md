---
plan_id: 2026-12-31-19-02-12_authenticated-advertisements
title: Carry authorized provider announcements on pinned onion meetings
summary: M03b M07b M08a M08b NET-001 NET-002 PRV-002 DSC-002 REP-003. Replace direct cache insertion in the scheduled handoff with checked ADD_PROVIDER and PUT_VALUE delivery in an explicit, limited two-frame profile.
status: past
created_at: 2026-12-31-19-02-12
---

# Carry authorized provider announcements on pinned onion meetings

M03b M07b M08a M08b NET-001 NET-002 PRV-002 DSC-002 REP-003. Replace direct cache insertion in the scheduled handoff with checked ADD_PROVIDER and PUT_VALUE delivery in an explicit, limited two-frame profile. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Require current source consent and a destination with its own grant for the sender and publisher. Parse and validate both frames before recording anything. No read-only service may accept an announcement.
- [x] Authenticate the sending device through the native onion circuit. Require an exact echo, reject wrong records, substitution and interruption, and keep admission separate from publication.
- [x] Run scheduled handoff with fresh advertisements at each stage. Verify race, minimum Go, bootstrap and record profile limits and source.

[Evidence and limits](../../journal/authenticated-advertisements.md)
