---
plan_id: 2026-12-31-18-21-34_cold-descriptors
title: Fetch a complete cold cache without disclosing sampled guards
summary: M03a M03b NET-001 NET-002 NET-003 PRV-001 RES-001. Request signed descriptor pages in consensus order through the fixed seed, with no guard-specific request.
status: past
created_at: 2026-12-31-18-21-34
---

# Fetch a complete cold cache without disclosing sampled guards

M03a M03b NET-001 NET-002 NET-003 PRV-001 RES-001. Request signed descriptor pages in consensus order through the fixed seed, with no guard-specific request. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Reuse signed page verification and circuit limits. Bind each seed page to the installed directory lifetime.
- [x] Bootstrap both participants without preloaded descriptors. Use independent verified caches for publication and lookup.
- [x] Verify stale epoch, cancellation and zero fallback behavior. Run bootstrap and record constraints.

[Evidence and limits](../../journal/cold-descriptors.md)
