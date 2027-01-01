# Short negotiated IPFS streams

M04a, M05b and M08a partial. SEC-001, INT-001, STO-002 and RES-001.
Both isolated block paths now require protocol agreement around the
pinned peer handshake. Used [multistream-select](https://github.com/libp2p/specs/blob/master/connections/README.md),
[libp2p TLS](https://github.com/libp2p/specs/blob/master/tls/tls.md),
[Yamux](https://github.com/libp2p/specs/blob/master/yamux/README.md)
and [Bitswap](https://specs.ipfs.tech/bitswap-protocol/).
Python struct packing of the network-order data header independently
confirmed the first SYN bytes. Tests checked agreement, a Kademlia
selection, protocol mismatch, repeated SYN, invalid ID, large frames,
control flood, cancellation and interrupted block retrieval. No general
multiplexer, long sessions, stock client or live transport claim.

Linux amd64 filtered bootstrap 20270101T011036.434711Z passed control,
governance, vet, tests, race, benchmark, CGO-free build and execution.
Two extra focused race runs and minimum Go tests passed under the
filter. 4,213/4,254 statements (99.04%). No new misses. The offline
consumer remains 6,189,963 bytes, control 1,821,735.
