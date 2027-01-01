# Offline service descriptor

M03a partial. The four-circuit and XML trials now take the offer from a
verified v3 service descriptor using the [period credentials](descriptor-period.md).
Independent Python hashlib and cryptography generated a deterministic
inner-layer fixture. Every one-byte mutation failed. Other tests cover
maximum uint64 revision, period substitution, altered ciphertext, expiry,
wrong relay and mismatched certified encryption key.

Linux amd64 Bootstrap `20270101T000049.050509Z` passed governance, vet,
tests, race, benchmark, CGO-disabled compile and execution. Four more race
runs, minimum Go package checks, socket-denied package tests and consumer
execution passed. Coverage 2,190/2,215 (98.87%). In addition to the prior
22 statements, two OS key generation failures and propagation of an
envelope creation error remain. The size guard inside that operation has
a separate oversized-input test. Consumer and control remain 3,962,103
and 1,821,735 bytes.

One IPv4 introduction and direct handoff are local restrictions. No live
HSDir, published service, independent client, external deployment review
or compatibility with arbitrary descriptors is claimed.
