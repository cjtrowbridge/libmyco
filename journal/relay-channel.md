# In-memory relay authentication

M03a partial. The internal client and synthetic responder negotiated TLS
1.3 and Tor link version 4 over net.Pipe. A changed TLS leaf prevented
authentication. The responder checked every client byte for VERSIONS and
NETINFO. No own address, authentication, account data or clock was sent.
Corrupt, truncated, duplicate, expired, misbound and critical-extension
cases failed, as did oversized sequences and interrupted handshakes.

Linux amd64 Bootstrap `20261231T233928.549457Z` passed governance, vet,
tests, race, benchmark, CGO-disabled compile and execution. Twenty more
race-enabled channel runs and Go 1.24.4 package tests passed. Channel
coverage 100%, aggregate 1,413/1,420 (99.51%). Misses are unchanged from
offline retention. Consumer 3,962,103 bytes versus 1,821,735 empty.
Internal link code is absent from that consumer. Measure again after
integration. No real relay or browser, TLS fingerprint, circuit, directory
fetch or listener is qualified. The node has no dialing path.
