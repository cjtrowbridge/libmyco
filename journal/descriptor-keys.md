# Relay key extraction

M03a remains offline. A synthetic chain binds pinned authority, signing
certificate, consensus method, relay entry and microdescriptor to advertised
X25519 and Ed25519 fields. Tests reject changed bytes, invalid field order,
ambiguous identities, NoEdConsensus, expiry and malformed policies. Legacy
RSA framing is discarded. Flag eligibility does not authorize a connection.

Bootstrap `20261231T233455.111602Z` passed on Linux amd64 including
governance, vet, tests, race, benchmark, CGO-disabled build and external
execution. Go 1.24.4 package tests also passed. Directory coverage 100%.
Aggregate 1,172/1,179 (99.41%) with the same seven defensive error returns
as offline retention. Consumer unchanged at 3,962,103 bytes because the
internal verifier remains isolated from the public package.

No real trust set, production consensus, network fetch, guard rotation,
identity handshake or circuit has been tested. The bounded parser supports
a subset of methods and formats and cannot establish relay reachability.
