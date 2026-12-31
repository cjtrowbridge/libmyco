# Four-circuit rendezvous

M03a partial. A service introduction, a client reservation, a client
introduction and a service rendezvous used four separate three-hop TLS
simulations. Only the service circuit matching the selected relay accepted
the request. The client checked the returned proof. A one-byte change
prevented installation. Endpoint virtual ciphers and digest states matched
in both directions. Negative tests included cancellation, short delivery,
role mismatch and denied introduction.

Linux amd64 Bootstrap `20261231T235226.339297Z` passed governance, vet,
tests, race, benchmark, CGO-disabled compile and consumer execution.
Four further race runs and minimum Go tests passed. Coverage 1,908/1,925
(99.12%). The same seventeen defensive statements remain as in hs-ntor.
Consumer 3,962,103 bytes, control 1,821,735. Simulated peers ran on
net.Pipe with direct offer handoff. No application data traversed a real
relay, and descriptor publication, discovery and stream handling are pending.
