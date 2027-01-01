# Native IPFS referral and starter withdrawal trial

M04b, M08a, M08d and M13 partial. DSC-002, DSC-004, RES-001, PUB-002
and SEC-002. Used [Kademlia distance and lookup](https://specs.ipfs.tech/routing/kad-dht/)
and the [closerPeers field](https://github.com/libp2p/go-libp2p-kad-dht/blob/master/pb/dht.proto).
Python hashlib independently ordered six binary test Peer IDs by XOR
distance to the IPNS key. Adverse cases included loops, timeouts,
bad frames, address conflicts, version conflicts, raw roots, quotas
and expiry. Lookup generated no I/O.

One compiled simulation, seven stores, one operator. A starter referred
a reader to a successor, with a cycle back to the starter and an
independent cache. First lookup and retrieval succeeded. The consumer
closed the starter, confirmed failure via that address, removed the
old hint and published a new revision. The original publisher then
closed. Both the returning reader and a fresh one retrieved the new
signed snapshot via the successor and replica. Withdrawal of the final
listing produced unavailability. No exit, HTTP, live DHT, independent
operators or sustained churn claim. Peer authentication and delivery
are simulated by exact endpoint matching here.

Filtered Linux amd64 bootstrap 20270101T011742.879299Z passed governance,
controls, vet, suites, benchmark, race, CGO-free build and consumer.
Two extra focused race runs and minimum Go checks passed. 4,361/4,401
statements (99.09%). No new misses. Consumer 6,270,029 bytes, control
1,821,735.
