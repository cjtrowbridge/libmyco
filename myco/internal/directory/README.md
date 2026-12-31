# Offline directory trust

This internal package checks signed consensus envelopes. Inputs are local
bytes and independently pinned identities. The result contains relay metadata only.

- `consensus_test.go`: Generate independent synthetic authorities and exercise quorum, signatures and freshness.
- `consensus.go`: Check bounded v3 microdesc signature envelopes, time and rollback against fixed trust inputs.
- `certificate.go`: Check two-way signing authority certificates against prior identity pins.
- `relays.go`: Authenticate signed IPv4 relay references and bind microdescriptor bytes.
- `directory_test.go`: Test certificate chains, rotation and relay validation with synthetic documents.
