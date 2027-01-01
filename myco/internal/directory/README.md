# Offline directory trust

This internal package checks signed consensus envelopes. Inputs are local
bytes and independently pinned identities. The result contains relay metadata only.

- `consensus_test.go`: Generate independent synthetic authorities and exercise quorum, signatures and freshness.
- `consensus.go`: Check bounded v3 microdesc signature envelopes, time and rollback against fixed trust inputs.
- `certificate.go`: Frame certificate bundles and check two-way authority signatures against prior identity pins.
- `relays.go`: Authenticate signed IPv4 relay references and bind microdescriptor bytes.
- `directory_test.go`: Test certificate chains, rotation and relay validation with synthetic documents.
- `descriptor.go`: Bind advertised ntor, identity and family data to a live signed snapshot.
- `descriptor_test.go`: Verify the signed chain, public field constraints, method changes and key substitution failures.
- `guard.go`: Select a bounded initial guard sample from authenticated weights and resolve it across refreshes.
- `guard_test.go`: Check sampling boundaries, missing weights and updates without replacement.
- `middle.go`: Select separate introductions, rendezvous relays and weighted middles.
- `middle_test.go`: Check weight classes, ticket boundaries, invalid descriptors and family exclusion.
- `path.go`: Validate a stable three-hop path from descriptor, guard, protocol and network constraints.
- `path_test.go`: Exercise path binding, expiry, unsupported protocol ranges and related relays.
- `ring.go`: Bind shared randomness to the signed clock and select v3 descriptor directory candidates.
- `ring_test.go`: Verify replica order, period changes, missing keys and ambiguous input.
