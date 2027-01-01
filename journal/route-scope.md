# Local client route constraints

M03b partial. NET-001 through NET-003. Tested route policy without
opening a stream. A pinned onion retains only the authenticated period
subcredential. Local approval is required to consider third-party exits
when there is no onion. Binding includes key, protocol and circuit role.
Signed path validation accounts for terminal flags, IPv4 summaries and
expiry. Rejected IPv6, special addresses, host syntax, unapproved ports,
stale paths, cancellation, substitution and excess retries. Two attempts,
one success and thirty seconds per plan. Actual IPFS and Tox transactions
through simulated third-party exits remain a separate check.

Linux amd64 bootstrap 20270101T010201.693603Z passed governance, vet,
tests, races, benchmark and CGO-free consumer. Four extra public race
runs, two focused route race runs, minimum Go and socket-denied checks
passed. 4,100/4,141 statements (99.01%). No new uncovered blocks.
6,189,963 bytes for the consumer, 1,821,735 for the control.
