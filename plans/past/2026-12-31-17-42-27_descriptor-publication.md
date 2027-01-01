---
plan_id: 2026-12-31-17-42-27_descriptor-publication
title: Publish both onion descriptor periods through owned circuits
summary: M03a and M03b, NET-001 through NET-003 and SEC-001. Derive authenticated placements for both overlapping service periods and require every scheduled receipt.
status: past
created_at: 2026-12-31-17-42-27
---

# Publish both onion descriptor periods through owned circuits

M03a and M03b, NET-001 through NET-003 and SEC-001. Derive authenticated placements for both overlapping service periods and require every scheduled receipt. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Construct a bounded two-period publication from two registered introduction circuits and a caller-reserved revision.
- [x] Upload immutable bytes only to selected replicas on streams owned by the active snapshot. Reject stale ownership and count only accepted responses.
- [x] Run isolated signed-directory and service fixtures, source governance, bootstrap, minimum Go and race checks. No live activity.

[Evidence and limits](../../journal/descriptor-publication.md)
