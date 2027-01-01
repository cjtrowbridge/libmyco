# Weighted middle selection

M03a / NET-001 and RES-001. Primaries.Build now requests a weighted
middle from the current signed snapshot and local microdescriptor map.
It keeps the chosen primary and required endpoint fixed. The draw helper
also serves guard sampling. At most 20,000 uint64 weights (160,000 bytes
of payload) and 32 candidate checks per attempt. A sparse cache can bias
the candidate pool and exhausting the bound can reject a viable route.

TestNET001MiddleWeights enumerates all three tickets for weights one and
two, verifies the four [consensus roles](https://spec.torproject.org/dir-spec/consensus-formats.html)
and rejects related relays, corrupt descriptors, duplicate or missing
weights, expiry and entropy failure. TestNET001PrimaryRetry now completes
a synthetic circuit with automatic middle selection. No endpoint discovery
or live Tor claim.

Bootstrap 20270101T013016.976070Z passed socket controls, race, coverage
4477/4519 (99.07%), build and external consumer, 6,298,564 bytes against
1,821,735 empty. Two focused race runs and the minimum Go tests passed.
