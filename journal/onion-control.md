# Isolated onion circuit setup

M03a partial. The simulated terminal relay verified the introduction
authentication key, nonce MAC and signature. A separate client reservation
returned its exact cookie only on success. Wrong acknowledgements, malformed
extensions, cancellation, repeated assignment and closed connections fail.
The test uses ephemeral keys and makes no descriptor or reachability claim.

Linux amd64 Bootstrap `20261231T234801.340083Z` passed governance, vet,
tests, race, benchmark, CGO-disabled compile and consumer execution.
Four further channel race runs and minimum Go tests passed. Coverage
1,728/1,741 (99.25%). The twelve prior defensive statements plus one
Ed25519 key generation failure remain unexecuted. Internal-only code
leaves consumer and control unchanged at 3,962,103 and 1,821,735 bytes.
