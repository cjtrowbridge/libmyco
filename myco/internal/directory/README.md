# Offline directory trust

This internal package checks signed consensus envelopes. Inputs are local
bytes and preauthenticated authority keys. It has no transport or relay API.

- `consensus_test.go`: Generate independent synthetic authorities and exercise quorum, signatures and freshness.
- `consensus.go`: Check bounded v3 microdesc signature envelopes, time and rollback against fixed trust inputs.
