# One-block onion transfer

M05b and M07b partial, STO-002, SEC-002, RES-001, NET-002 and PRV-002.
Used the [Bitswap message schema](https://specs.ipfs.tech/bitswap-protocol/)
to encode one default Block want and one payload. Fixed hello-world bytes
check length and field order. No claim of independent implementation
interoperability, native stream negotiation or IPFS peer authentication.

Tested the feed, UnixFS directory and stylesheet. Reject noncanonical,
extra and truncated bytes, oversized data, unrelated local blocks, former
revisions and requests after withdrawal. Cut a multi-cell response after
the first cell, retry with a changed payload, then retry successfully.
Only the final attempt installed data. Revocation denied another transfer
and left the earlier copy intact. Public consumer imports the verified
feed via frames at each handoff, using manually selected sources.

Linux amd64 bootstrap `20270101T001818.137731Z` passed governance, vet,
tests, races, benchmark and CGO-free build and execution. Two additional
channel race runs, minimum Go tests and socket-denied suites and consumer
passed. 2,633/2,664 (98.84%). All new framing and exchange statements
reached. Same 31 prior misses. Consumer 5,005,872 bytes, control 1,821,735.
