---
plan_id: 2026-12-31-16-01-55_guard-checkpoint
title: Retain the authenticated directory checkpoint and guard sample
summary: M03a restart continuity for NET-001, NET-003, SEC-001 and PRV-001.
status: past
created_at: 2026-12-31-16-01-55
---

# Retain the authenticated directory checkpoint and guard sample

M03a restart continuity for NET-001, NET-003, SEC-001 and PRV-001. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Persist the ordered initial sample and accepted consensus digest under authenticated local encryption. Separate explicit initialization from refresh and bind the independent authority roster.
- [x] Refuse rollback, altered records, lost state, missing sampled guards and wrong keys without drawing new identities. Preserve last accepted bytes under cancellation.
- [x] Exercise restart using a synthetic signed directory and verify disk protection and offline operation. Keep guard confirmation and automatic rotation pending.
- [x] TST-002. Instrument cross-package tests, merge duplicate set-mode coverage entries once and reject inconsistent counts.

[Evidence and limits](../../journal/guard-checkpoint.md)
