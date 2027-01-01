# Mutual peer proof inside the onion circuit

M04a and M05b partial, NET-002, NET-003, SEC-001, SEC-002 and STO-002.
Both isolated device and onion tests use the same TLS verifier. The
onion trial uses ephemeral synthetic device credentials. The storage
trial loads protected keys. Combining production lifecycle and transport,
native negotiation and live NAT observation remains open.

No plaintext block stream remains. After the joined service accepts only
the fixed port and empty address, require a mutually pinned TLS session
before dispatch. Cap each direction at 49 cells including the handshake.
Cut after 12 downstream cells in the interruption fixture. Corrupt a
response before TLS and require independent CID rejection. A wrong
device, malformed handshake and forbidden address cannot reach lookup.

Linux amd64 bootstrap `20270101T002401.556710Z` passed governance,
vet, tests, races, benchmark, CGO-free build and execution. Two further
channel race runs, minimum Go tests and socket-denied suites and consumer
passed. 2,745/2,786 (98.53%). In addition to 37 prior misses, four I/O
errors remain at client BEGIN write and acknowledgement, request write
and authenticated request read. They terminate the exchange and release
the circuit. Consumer 5,385,314 bytes, control 1,821,735.
