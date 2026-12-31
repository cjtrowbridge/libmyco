# Isolated three-hop establishment

M03a partial. The success case runs from a generated authority certificate
and signed directory through weighted sampling, path checks, the
[in-memory link](relay-channel.md), [first hop](first-hop.md) and two
separate extension exchanges. The test responder on a single net.Pipe
models three independent key pairs and checks requests and digest bytes.
Altered padding on the second extension, a wrong proof, an inbound early
cell, failed TLS identity, bad key and cancellation did not return circuits.

Bootstrap `20261231T234531.305313Z` passed Linux amd64 governance, vet,
tests, race, benchmark, CGO-disabled compile and consumer execution.
Five additional channel race passes and minimum Go package tests passed.
Coverage 1,652/1,664 (99.28%). Seven earlier defensive statements remain
from offline retention, three handle OS randomness failures and two handle
the path expiring during a successful exchange. Initial expiry rejection
is tested. The public consumer remains 3,962,103 bytes against 1,821,735
empty. Measure again once integrated.

No real relays, independent peer implementations, live credentials,
onion service or application streams were used. Path proposals in tests
are manual. Uniform network behavior, fair middle selection, extension
negotiation, production review and persistent guard management remain open.
