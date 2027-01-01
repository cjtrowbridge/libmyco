---
plan_id: 2026-12-31-19-16-55_service-rollover
title: Restart isolated XML hosting after verified directory changes
summary: M03a M03b M04c NET-001 NET-003 DSC-003 RES-002. Keep a single local document worker reservation across signed directory changes. Require fresh local guard bindings and cache before signing. Revoke on suspension and shutdown.
status: past
created_at: 2026-12-31-19-16-55
---

# Restart isolated XML hosting after verified directory changes

M03a M03b M04c NET-001 NET-003 DSC-003 RES-002. Keep a single local document worker reservation across signed directory changes. Require fresh local guard bindings and cache before signing. Revoke on suspension and shutdown. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Exercise replacement through signed refresh and observe a second distinct, accepted publication with no reuse of the old stream source.
- [x] Test failed replacement cache, cancellation during rollover and suspension followed by immediate resume. Prevent retries on unchanged epochs or ordinary failure.
- [x] Run offline coverage, concurrency and consumer gates, document limitations and close.

[Evidence and limits](../../journal/service-rollover.md)
