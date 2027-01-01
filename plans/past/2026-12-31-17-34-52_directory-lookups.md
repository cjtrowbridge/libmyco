---
plan_id: 2026-12-31-17-34-52_directory-lookups
title: Cancel pending lookups on directory and node changes
summary: M03b, M08a and M13. Bind native IPNS lookup steps to a verified Tor directory lifetime for NET-003, DSC-002 and API-002.
status: past
created_at: 2026-12-31-17-34-52
---

# Cancel pending lookups on directory and node changes

M03b, M08a and M13. Bind native IPNS lookup steps to a verified Tor directory lifetime for NET-003, DSC-002 and API-002. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Require a live checkpoint on a node-bound lookup. Retire the pending reply on replacement, closure or suspension with no worker.
- [x] Preserve the standalone packet codec and unchanged authenticated refresh. Exercise public recovery from an interrupted lookup.
- [x] Recheck cancellation, coverage, binary size and the compiled consumer with sockets denied.

[Evidence and limits](../../journal/directory-lookups.md)
