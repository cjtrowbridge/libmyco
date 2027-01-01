# Isolated protocol clients on third-party paths

M03b and M04a partial. NET-001 through NET-003, INT-002 and INT-004.
Tests use signed synthetic snapshots and three-hop client circuits.
All destinations are bytes in terminal fixtures. No DNS, sockets,
outbound connections, public relays or local exit operation.

TestNET001RemoteBlock checked the exact remote resolution frame, refused
a changed answer before BEGIN, then checked a numeric IPv4 BEGIN. A
refused port allowed one retry with the same policy and a new circuit.
The client authenticated the IPFS device and retrieved a signed feed's
block. A dropped stream, changed address or empty CONNECTED failed.
Local resolution still worked. TestNET001RemoteChat exercised two
independent Tox clients, relay authentication and acknowledged text.
The tests use the [remote lookup](https://spec.torproject.org/tor-spec/remote-hostname-lookup.html)
and [stream framing](https://spec.torproject.org/tor-spec/opening-streams.html)
profiles with deliberate restrictions. Native IPFS negotiation, real
Tor routing, independent peers and NAT remain unverified.

Linux amd64 bootstrap 20270101T010608.819056Z passed governance, vet,
tests, races, benchmark and CGO-free consumer. Two extra focused circuit
race runs, four public race runs, minimum Go and socket-denied suites
and consumer passed. 4,136/4,177 statements (99.02%), no new missed
blocks. Consumer 6,189,963 bytes, control 1,821,735. Channel integration
is exercised by the package suites separately from the consumer.
