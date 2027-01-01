# Replica binding

M03a and M03b partial, NET-001, NET-003, RES-001 and SEC-001.
Signed eight-directory fixtures now determine the current period, a
uniform random download replica, and the corresponding upload target.
Validate direction, identity pair, circuit key, endpoint and lifetime.
The trial only sends to the shared replica. Its in-memory links and
first two hops remain test-supplied. No retry scheduler or live capability.

Linux amd64 bootstrap `20270101T001253.489679Z` passed governance,
vet, tests, races, benchmark, CGO-free build and consumer execution.
Four further channel race runs, minimum Go tests, socket-denied package
tests and consumer passed. 2,473/2,504 statements (98.76%). Alongside
27 earlier misses, four failure returns cover placement rejection after
clock validation, random source failure, a second key read after the same
immutable descriptors already passed and expiration during transfer.
Placement failure and time boundaries have direct lower-level tests.
All four failures discard the result. Consumer and control remain
4,976,955 and 1,821,735 bytes.
