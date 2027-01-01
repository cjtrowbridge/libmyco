---
plan_id: 2026-12-31-17-14-22_iterative-routing
title: Follow bounded onion-only Kademlia referrals
summary: M04b, M08a, M08d and M13. DSC-002, DSC-004, RES-001, PUB-002 and SEC-002. Test starting contact withdrawal without a public destination or automatic dial.
status: past
created_at: 2026-12-31-17-14-22
---

# Follow bounded onion-only Kademlia referrals

M04b, M08a, M08d and M13. DSC-002, DSC-004, RES-001, PUB-002 and SEC-002. Test starting contact withdrawal without a public destination or automatic dial. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Support explicitly authorized native IPFS routing introductions independent of HTTP, Tox and subscriptions. Return ordered Kademlia closer peers on a miss.
- [x] Bound lookup by time, keys and attempts. Reject wrong identities and contradictory records. Resolve a new version after withdrawing the original introduction in the consumer.
- [x] Test malicious replies, loops, stale and unreachable peers, conflicts, cancellation and the filtered acceptance suite. Record the absence of real independent operators.

[Evidence and limits](../../journal/iterative-routing.md)
