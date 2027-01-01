---
plan_id: 2026-12-31-16-49-00_headless-processes
title: Run the public consumer across process boundaries
summary: M13, API-002, INT-004 and RES-003. Qualify offline supported operations independently of the open live milestones.
status: past
created_at: 2026-12-31-16-49-00
---

# Run the public consumer across process boundaries

M13, API-002, INT-004 and RES-003. Qualify offline supported operations independently of the open live milestones. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Connect the compiled consumer to a separate process over bounded anonymous pipes. Exercise publish, follow, encrypted messaging, backpressure and disconnection.
- [x] Reopen in a fresh process for offline verification and release claims. Add missing failure and recovery probes and map all supported features.
- [x] Measure footprint, repeat with network disabled, check build and race results and report missing live evidence separately.

[Evidence and limits](../../journal/headless-processes.md)
