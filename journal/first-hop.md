# First-hop circuit exchange

M03a remains partial. A separate Python fixture used cryptography X25519
and AES-CTR with hashlib SHA-3 and SHAKE, fixed synthetic inputs and
the published transcript. The Go client matched the 129-byte request
and 92 bytes of key material. Each of 65 single-byte reply modifications
failed. Tests also rejected mismatched framing, an authenticated malformed
extension count, invalid peer key, reused state and a stalled exchange.
A fixed test client ephemeral made the successful TLS transcript reproducible.
A fresh production ephemeral did not match that fixed responder.

Linux amd64 Bootstrap `20261231T234159.382894Z` passed governance, vet,
tests, race, benchmark, CGO-disabled compile and consumer execution.
Fifteen additional race-enabled channel runs and Go 1.24.4 tests passed.
Coverage 1,512/1,521 (99.41%). Alongside seven prior defensive returns,
two statements handle standard-library key generation failure. There
is no injected production randomness failure. The internal code remains
outside the consumer at 3,962,103 bytes versus 1,821,735 empty.

No live traffic, real relay, negotiated extensions, independent security
review, onward circuit or application stream. Do not treat a synthetic
transcript as evidence of deployment readiness.
