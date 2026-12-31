# M03a offline onion identity

2026-12-31, Go 1.24.4 on Linux amd64. Reviewed Gonion, Bine,
OpenBazaar and OnionShare and the further leads in PRIOR_ART.md.
The external consumer initially failed on the missing CreateOnionIdentity
and OnionAddress calls. The implementation uses standard Go packages,
an independent Ed25519 key and the existing protected record writer.

Tests checked all three Tor address examples, explicit setup, duplicate
refusal, missing data, cancellation, wrong protection, cross-role
substitution, truncation and tampering. The compiled consumer reopened
the same address after restart. Restoring the publishing account in a
fresh directory did not create an onion key.

A disposable Linux seccomp launcher killed a socket creation control
with SIGSYS. The same policy denied socket creation, connect, bind, listen,
accept, send and receive socket calls and io_uring_setup. The offline
consumer exited 0. No public Tor connection was attempted. This procedure
was a separate local check. No seccomp dependency ships with the library.
No relay, proxy, exit role, dialer or listener is implemented. The test
does not establish how a future network implementation behaves.

Bootstrap passed source governance, vet, gate checks, tests, race detection,
compilation and the consumer. The consumer measured 2,989,195 bytes and
the empty control 1,558,842 bytes. Coverage was 229/232 statements.
The added uncovered return in onion_linux.go handles the same Ed25519
generation error discussed in the [coverage review](coverage.md). The
default Go random source on this target has no recoverable short read.

M03a remains partial. Directory authentication, guards, circuits,
service descriptors, introduction and rendezvous remain unimplemented.
M03b must reject all local exit and proxy behavior before live use.
