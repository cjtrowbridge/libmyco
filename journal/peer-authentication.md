# Independent installation credentials

M04a partial, ID-002, DSC-001, SEC-001, NET-001 and NET-003. Used the
[libp2p TLS specification](https://github.com/libp2p/specs/blob/master/tls/tls.md).
Mutually pinned isolated TLS succeeds. Reject a substituted or absent peer,
malformed proof, invalid self-signature, stale identity, unsupported ALPN
and interrupted handshake. External consumer checks restart, separation
and recovery. No listener, protocol negotiation, NAT trial or independent
peer implementation. A handshake alone confers no sharing permission.

The first restart exposed an incorrect fixed-width record header. Both
installation roles now use the existing record size with separate labels.
A mismatched peer initially waited for the handshake timeout on a synchronous
pipe. Close immediately when the identity check fails.

Linux amd64 bootstrap `20270101T002119.117177Z` passed governance, vet,
tests, races, benchmark and CGO-free build and execution. Four additional
package race runs, minimum Go tests and socket-denied suites and consumer
passed. 2,704/2,741 (98.65%). Prior onion key generation failure moved to
the shared device code. Six additional misses cover ephemeral entropy,
certificate creation and propagation failures and skipping an unrelated
extension. Unknown critical extensions are explicitly tested. Consumer
5,386,114 bytes including the TLS import, control 1,821,735 bytes.
