# Offline Tor consensus authentication

2026-12-31 on Linux amd64. The first test failed to compile against
missing Authority, Consensus and Verify. The resulting internal verifier
checks a narrow microdescriptor signature envelope against independently
provided test keys. It returns no relay addresses or dialing capability.

SEC-001 tests accepted three of four distinct signatures, rejected a tie,
excluded unknown, invalid and expired signers, rejected duplicate pins and
verified changes to signed data cannot silently replace a checkpoint.
They checked malformed framing, input bounds, validity times, replay of
an older epoch, and conflicts at one epoch. A synthetic public fixture
signed outside Go with OpenSSL 3.5.10 verified the same byte boundary and
signature encoding. No private fixture key was retained.

The full Go 1.26.12 bootstrap passed governance, vet, coverage gate,
race tests, build and consumer. Directory statement coverage was 100%.
Overall coverage was 338/341 (99.12%). The same three defensive returns
remain documented in the prior onion identity and coverage journals.
Go 1.24.4 also passed both package suites offline. The consumer stayed
at 3,133,776 bytes because it does not yet call this internal package.

M03a remains partial. Synthetic documents omit real relay data. No live
directory operation, public authority authentication, anonymity or outage
behavior was demonstrated. Next verify the binding from a pinned authority
identity to each signing certificate before trusting externally supplied keys.
The prohibition against local exit operation remains unconditional.
