# Matching a service rendezvous on a prepared guard

M03a M03b NET-001 NET-002 NET-003 SEC-001. The service acquired a primary from its own retry budget and completed TLS and the first hop before the client chose between two eligible relay identities. The opaque fixture matched the actual last hops. Only the authenticated fingerprint participates in signed path lookup. All link and key fields must match before any extension. The handler has no stream source. The same owned connection carries the rendezvous proof and a single local XML response.

A second guard fixture rejected even one extra byte after first-hop authentication. Unknown identity, substituted address and key, introduction reuse, missing HSRend, invalid MAC, replay, cancellation and reusing a spent guard produced no extensions. A failed initial link entered guard backoff. Review exposed a comparison issue with guards advertising terminal protocols. Computing both hop records with the same constructor fixed it and the guard fixture now advertises HSRend.

Bootstrap 20270101T020758.006782Z passed socket control, race checks, compile and consumer. Coverage 5389/5482 (98.30%) with fixtures and 5068/5138 (98.64%) library. Consumer 7,385,397 bytes, empty 1,821,735. Three targeted repetitions, two focused race repetitions and the Go 1.24 suite passed. Uncovered branches in match.go cover expiration between checks, unexpected first-hop mismatch and interrupted extension. The shared path and extension tests cover those underlying checks.

This is an isolated, one-use service path. It does not provide a live guard dialer, independent compatibility evidence or long-running request dispatch.
