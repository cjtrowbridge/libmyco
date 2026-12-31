# Initial guard sampling

Synthetic signed bandwidth fields and role weights now drive the M03a
first draw. Injected tickets cover all three outcomes for weights one
and two. The first relay wins once and the second twice. A separate
40-candidate trial with system randomness produced 20 distinct identities.
Expiry, unavailable randomness, invalid weights and disappearance of all
sampled members fail closed. Refresh lookup preserves original order.

Linux amd64 Bootstrap `20261231T233652.360850Z` passed governance, vet,
tests, race, benchmark, CGO-disabled build and consumer execution.
Directory coverage 100%, aggregate 1,271/1,278 (99.45%). Seven defensive
error returns are unchanged from offline retention. Consumer 3,962,103
bytes, control 1,821,735. The sampling code stays internal and offline.
Production requires durable samples, guard lifetime and path policy,
network parameter handling, confirmed circuits and reachability trials.
No endpoint or remote exit role can initiate network activity here.
