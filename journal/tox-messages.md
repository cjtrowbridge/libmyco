# Ordered encrypted delivery

M09b, M10a and M13 partial. MSG-002, MSG-003, INT-002, INT-004,
RES-001 and API-002. Used [Tox net_crypto and Messenger](https://toktok.ltd/spec).
For the fixed PyNaCl secretbox packet, use bytes 0–31 as key, 0–23 as
nonce and eight zero bytes followed by 0x40 and ASCII message as payload.
Compare the complete header and ciphertext.

Two isolated stores exchange confirmation, text, retry and receipt via
opaque packets. No repeated display after lost acknowledgment. Test
reflection, mutation, stale sequence, queue limits, nonce exhaustion,
block and signal expiry. The external consumer verifies these public
session calls including lost acknowledgment and indicator opt-in.
Does not establish durable delivery, deduplication after a new handshake,
live relay compatibility or independent client interoperability.

Linux amd64 bootstrap `20270101T003708.909254Z` passed governance, vet,
tests, races, benchmark and CGO-free build and execution. Four further
public package race runs, minimum Go tests, socket-denied suites and
consumer passed. 3,396/3,439 (98.75%). Same 43 prior misses.
Consumer 5,661,444 bytes, control 1,821,735 bytes.
