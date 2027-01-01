---
plan_id: 2026-12-31-19-58-55_scheduled-directory
title: Schedule guarded directory refresh from signed freshness
summary: M03a, M03b. Exercise NET-001, NET-003, SEC-001 and RES-001 using the current epoch and a disposable checkpoint key.
status: past
created_at: 2026-12-31-19-58-55
---

# Schedule guarded directory refresh from signed freshness

M03a, M03b. Exercise NET-001, NET-003, SEC-001 and RES-001 using the current epoch and a disposable checkpoint key. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Reserve one attempt, wait for freshness, bound the transfer and cancel on shutdown, suspension or supersession.
- [x] Verify a signed update and certificate transfer, same-snapshot behavior, interrupted credential access, blocked acquisition and deadline expiry with virtual time.
- [x] Run bootstrap and compatibility checks. Document limits including the absence of live retrieval.

[Evidence and limits](../../journal/scheduled-directory.md)
