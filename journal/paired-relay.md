# Restricted Tox TCP relay profile

M03b, M04a, M04c and M09b partial. NET-001 through NET-003, DSC-003
and INT-002. Two preapproved clients and two existing in-memory streams.
Followed the [TCP handshake and packet layouts](https://toktok.ltd/spec).
PyNaCl independently generated the 128-byte client handshake. Inputs
were successive byte ranges 0–31 for the client secret, 32–63 for the
relay secret, 64–95 for the temporary secret, 96–119 for the base nonce
and 120–143 for the encryption nonce. All are disposable test values.

The relay authenticated both route requests and forwarded eight synthetic
packet bodies. Wrong pins, malformed frames, corruption, wrong order,
unapproved routes, interrupted writes and missing confirmation failed.
No socket, forwarding by address, public peer or inner delivery claim.
Next join two onion streams and pass actual encrypted contact traffic.

Linux amd64 bootstrap 20270101T005434.040058Z passed governance, vet,
tests, race, benchmark, CGO-free build and consumer. Four extra race
runs of public and relay packages, minimum Go and socket-denied checks
passed. 3,917/3,960 statements (98.91%), same 43 misses. Consumer
6,163,187 bytes and control 1,821,735. The internal relay is currently
exercised by package tests only.
