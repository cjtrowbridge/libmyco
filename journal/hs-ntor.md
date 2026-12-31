# Service handshake vectors

M03a partial. Tor's published hs-ntor fixture matched the complete
encrypted request, authentication result and key seed. Fresh disposable
client and service keys agreed on the 128-byte schedule. Wrong destination,
wrong subcredential, malformed sizes, replay, duplicate completion,
modified bytes and capacity exhaustion failed. The fixture uses public
test values only. It exercises no browser or network connections.

Linux amd64 Bootstrap `20261231T235019.407833Z` passed governance, vet,
tests, race, benchmark, CGO-disabled compile and consumer execution.
Four additional channel race runs and minimum Go tests passed. Coverage
1,831/1,848 (99.08%). In addition to thirteen prior defensive statements,
three key generation failures and an ECDH failure after the same public
input already succeeded remain unexecuted. Consumer 3,962,103 bytes and
control 1,821,735. These internal checks do not affect those sizes.

Descriptor validation, relay delivery, key rotation and service streams
remain separate obligations. Neither side can dial a supplied address.
