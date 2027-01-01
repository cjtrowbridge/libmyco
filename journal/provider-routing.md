# Terminal routing and successive departures

M06b, M08a, M08b and M08c partial. DSC-002, PUB-002, PRV-002, REP-003,
RES-001. Used [IPFS routing](https://specs.ipfs.tech/routing/kad-dht/),
[IPNS binary keys](https://specs.ipfs.tech/ipns/ipns-record/) and
[onion3](https://github.com/multiformats/multiaddr/blob/master/protocols.csv).
The wire subset has one framed terminal answer and rejects unsupported
fields. No iterative lookup, independent DHT, quorum, live service or
evidence of public compatibility. A cached provider can disappear.

The compiled consumer models four stores and two independent routing caches.
The harness supplies authenticated sender IDs and maps exact returned
device and address pairs to simulated endpoints. Each reader gets the
trusted name and routing entry. Verify the record, request providers,
retrieve the UnixFS root, extract and fetch the leaf and independently
verify and import the publication. Stop the old source and drop each
listing. Verify unavailability after removal. Remove the initial routing
cache before the second transfer. Check identical XML and provenance.
No global provider index is read by the lookup. This is one process.

Test altered records, changed endpoints, sender substitution, version
conflicts, expiry, 20 per-name and 64 total limits, withdrawal and restart
boundaries. No automatic advertising or routing from retained data.

Linux amd64 bootstrap `20270101T002821.949840Z` passed governance, vet,
tests, races, benchmark and CGO-free build and execution. Four additional
public package race runs, minimum Go tests and socket-denied packages and
consumer passed. 2,919/2,960 statements (98.61%). Same 41 prior misses.
Consumer 5,447,189 bytes, control 1,821,735 bytes.
