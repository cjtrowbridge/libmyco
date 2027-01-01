# Client introduction binding

M03a, NET-001 and SEC-001. Fetch now takes the authenticated snapshot
and cached microdescriptors instead of an advance introduction choice.
The fetch target carries the snapshot digest. Verify the service envelope
and revision, resolve the relay identity, and recheck the complete
[link specifiers](https://spec.torproject.org/tor-spec/create-created-cells.html),
ntor key and service certificates. Return a snapshot index only on success.

TestSEC001ResolveIntroduction checks altered address, identities, key,
unknown and ineligible relay, stale revision, missing descriptor, expiry
and snapshot substitution. The isolated meeting fixtures check the
resolved index against the simulated endpoint before proceeding. Single
IPv4 introduction only. Scheduling, live path use and external service
compatibility remain open.

Bootstrap 20270101T013230.359475Z passed socket control, race, coverage
4514/4557 (99.06%), build and the 6,298,500 byte consumer (1,821,735
empty). The malformed specifier parser has direct tests. Its propagation
from a correctly signed malformed inner document remains uncovered.
Two focused race runs and minimum Go suites passed.
