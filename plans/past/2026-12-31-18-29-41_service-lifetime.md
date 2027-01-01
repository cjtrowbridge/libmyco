---
plan_id: 2026-12-31-18-29-41_service-lifetime
title: Measure service shutdown and headless consumer costs
summary: M03a M03b M13 RES-001 RES-002 RES-003 API-002 TST-002. Measure repeated isolated publication, idle worker lifetime and external consumer costs separately.
status: past
created_at: 2026-12-31-18-29-41
---

# Measure service shutdown and headless consumer costs

M03a M03b M13 RES-001 RES-002 RES-003 API-002 TST-002. Measure repeated isolated publication, idle worker lifetime and external consumer costs separately. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Exercise both idle registrations after publishing. Check ownership, preparation count, worker and descriptor settlement after cancellation and retirement.
- [x] Measure the uninstrumented external consumer, repeat under race and inspect separate coverage and dependency evidence.
- [x] Update roadmap and resource evidence with measured limits. Run bootstrap and confirm no test fixture enters the consumer graph.

[Evidence and limits](../../journal/service-lifetime.md)
