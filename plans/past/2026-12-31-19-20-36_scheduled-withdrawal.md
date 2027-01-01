---
plan_id: 2026-12-31-19-20-36_scheduled-withdrawal
title: Exercise scheduled Tox relay replacement after starter shutdown
summary: M09b M09c M04c MSG-001 MSG-002 DSC-004 NET-002. Exercise a distinct independently approved relay found through an isolated signed feed after the original service closes. Preserve known peer scope.
status: past
created_at: 2026-12-31-19-20-36
---

# Exercise scheduled Tox relay replacement after starter shutdown

M09b M09c M04c MSG-001 MSG-002 DSC-004 NET-002. Exercise a distinct independently approved relay found through an isolated signed feed after the original service closes. Preserve known peer scope. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Share the bounded two-client trial across relay identities. Stop the starter, obtain the replacement through scheduled peer discovery and require fresh independent authorization.
- [x] Reload an approved identity. Demonstrate rejection of missing and stale routing keys and recovery with independently provisioned routing information.
- [x] Run the full offline suite, minimum compiler and focused races. Document the open cold-discovery requirement.

[Evidence and limits](../../journal/scheduled-withdrawal.md)
