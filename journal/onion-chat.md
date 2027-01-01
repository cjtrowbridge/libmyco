# Relayed private text across two isolated onion paths

M03a, M03b, M04a, M04c, M09b and M13 partial. INT-002, NET-001 through
NET-003, MSG-002. Two independently built service fixtures terminate
virtual port 33445 at one paired relay. Real cookie, session, confirmation,
maximum text and authenticated receipt passed. The relay receives neither
endpoint's long-term key material nor a network destination. The two
service fixtures use separate synthetic onion identities. This does not
demonstrate concurrent real clients at one published service.

A wrong routing key, wrong inner contact, tampered envelope, unearned
acknowledgment, attempted address selection and interrupted writes failed.
The compiled consumer rejected a reflected handshake, retired that
session and opened a fresh pair. The initial consumer run exposed a
missing local routing key setup in the fixture. Fixed before rerunning.

Linux amd64 bootstrap 20270101T005833.305600Z passed governance, vet,
tests, race, benchmark and CGO-free consumer. Extra public races ×4,
focused circuit races ×2, minimum Go and socket-denied checks passed.
4,039/4,081 statements (98.97%). The new relay components and shared
short stream had no missed statements. Prior I/O failures at stream
opening are now tested. Remaining misses in block.go cover authenticated
request read and write errors. Consumer 6,189,971 bytes, control 1,821,735.
No live networking, NAT or independent Tox claim.
