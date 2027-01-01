# Tox identity and local consent

M09a partial, MSG-001, INT-002, INT-004, SEC-001 and SEC-002. Implemented
the [Tox ID layout](https://toktok.ltd/spec) and local key-bound consent.
Independent fixture uses bytes 0 through 31, nospam D2CABCD1 and
alternating Python XOR reductions giving 6E1B. Host-supplied secret
protection only. No public network, remote handshake or friend request
was exercised. Native client compatibility remains unverified.

Checked distinct keys, no implicit reciprocal grant, self-contact,
invalid IDs, changed nospam, explicit unblock, persistence, tampering,
permission limits, lock and interrupted replacement. A canceled commit
before rename leaves prior bytes intact and locks the current identity.
External consumer opens no publisher or IPFS identity for this case.

Linux amd64 bootstrap `20270101T003116.480971Z` passed governance,
vet, tests, races, benchmark and CGO-free build and execution. Four
additional public-package race runs, minimum Go tests, socket-denied
suites and consumer passed. 3,081/3,124 statements (98.62%).
Alongside 41 prior misses, OS X25519 generation and read failure after
stat stop before activation. Consumer 5,503,156 bytes, control 1,821,735.
