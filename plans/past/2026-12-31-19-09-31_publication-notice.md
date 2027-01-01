---
plan_id: 2026-12-31-19-09-31_publication-notice
title: Notify headless consumers of verified publication changes
summary: M07a M13 API-001 API-002 REP-001 TST-002 RES-002. Broadcast one lazy edge on durable publication changes, with no payload queue or extra goroutine. Recheck through public reads after slow consumption.
status: past
created_at: 2026-12-31-19-09-31
---

# Notify headless consumers of verified publication changes

M07a M13 API-001 API-002 REP-001 TST-002 RES-002. Broadcast one lazy edge on durable publication changes, with no payload queue or extra goroutine. Recheck through public reads after slow consumption. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Exercise the subscription pattern in the compiled external module, including slow and absent readers, restart and closure.
- [x] Confirm duplicate, canceled and stale imports cannot wake a consumer. Test concurrent registration, pruning and a scheduled replica update.
- [x] Run complete coverage and consumer checks and document ordering, memory and scope.

[Evidence and limits](../../journal/publication-notice.md)
