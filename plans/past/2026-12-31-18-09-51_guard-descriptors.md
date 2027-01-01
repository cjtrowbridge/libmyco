---
plan_id: 2026-12-31-18-09-51_guard-descriptors
title: Fetch signed microdescriptors on isolated directory streams
summary: M03a M03b NET-001 NET-002 NET-003 RES-001. Fill a bounded descriptor cache from a current authenticated guard and signed consensus only.
status: past
created_at: 2026-12-31-18-09-51
---

# Fetch signed microdescriptors on isolated directory streams

M03a M03b NET-001 NET-002 NET-003 RES-001. Fill a bounded descriptor cache from a current authenticated guard and signed consensus only. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Select a bounded batch of missing signed digests. Use a fixed BEGIN_DIR request and revalidate each response before cache updates.
- [x] Test bad status, substitutions, partial and duplicate replies, canceled work and retirement.
- [x] Verify the resulting cache drives the isolated peer exchange. Run bootstrap and document remaining bootstrap gaps.

[Evidence and limits](../../journal/guard-descriptors.md)
