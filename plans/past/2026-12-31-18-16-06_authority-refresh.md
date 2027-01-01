---
plan_id: 2026-12-31-18-16-06_authority-refresh
title: Retrieve pinned authority certificates during isolated refresh
summary: M03a M03b NET-001 NET-002 NET-003 SEC-001 RES-001. Allow a local refresh to request a bounded signing certificate bundle without learning pins from it.
status: past
created_at: 2026-12-31-18-16-06
---

# Retrieve pinned authority certificates during isolated refresh

M03a M03b NET-001 NET-002 NET-003 SEC-001 RES-001. Allow a local refresh to request a bounded signing certificate bundle without learning pins from it. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Separate untrusted certificate framing from signature and pinned majority verification.
- [x] Share the fixed directory reader between consensus and certificate operations. Never accept caller-supplied request targets.
- [x] Exercise unknown, duplicate and malformed bundles and signed refresh with no preloaded certificates. Run bootstrap and document limits.

[Evidence and limits](../../journal/authority-refresh.md)
