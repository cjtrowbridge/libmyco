# Directory placement

M03a, NET-001, SEC-001, RES-001. Used the [v3 placement rules](https://spec.torproject.org/rend-spec/deriving-keys.html)
with [default parameters](https://spec.torproject.org/param-spec.html).
Both spellings of the default interval in those documents are recognized.
No missing-value fallback. No transport. Input limited to the snapshot's
20,000 relay ceiling and 16 MiB consumed microdescriptor bytes per pass.

Independent Python hashlib SHA3-256, struct big-endian unsigned 64-bit
integers and bisect produced the fixture indices. For periods 20817 and
20818 use 32 copies of byte 1 and 2 respectively as shared randomness,
42 for the blinded key and bytes 1 through 10 repeated per relay key.
Compare the two spreads including overlap, wraparound, and both sides
of noon. Reject incomplete, malformed, duplicate and expired data.

Linux amd64 bootstrap `20270101T000810.867938Z` passed governance, vet,
tests, races, benchmark and CGO-free build and execution. Four additional
directory race runs, minimum Go checks and socket-denied tests and consumer
passed. 2,369/2,396 statements (98.87%). Same 27 misses as the guard
checkpoint review. Consumer 4,976,955 bytes, control 1,821,735 bytes.
Selection only. Independent interoperability and network validation remain.
