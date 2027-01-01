# IPNS and provider discovery on negotiated streams

M05b, M08a through M08c partial. DSC-002, SEC-002 and RES-001.
Closed the synthetic publisher before a second installation imported
the snapshot, pinned it and consented to advertising. A separate cache
accepted an explicitly provisioned device ID. The reader queried the
cache through authenticated Kademlia streams, rejected a damaged record,
recovered the publisher's original signature and located the second
installation by multihash. Verified the replica's public XML locally.
After withdrawal the cache returned no usable answer. Invalid frames
never reached the lookup callback. No availability inference from a hint.

Each request uses fresh synthetic service credentials with independently
pinned device keys. No continuous service, automatic advertisement,
integrated replica dial, live interoperability or iterative routing claim.

Filtered Linux amd64 bootstrap 20270101T011306.091799Z passed controls,
governance, vet, suites, race, benchmark and CGO-free consumer. Two
further focused race runs and minimum Go checks passed. 4,225/4,265
statements (99.06%). Previously uncovered authenticated request read
errors are now exercised. Consumer 6,189,963 bytes, control 1,821,735.
