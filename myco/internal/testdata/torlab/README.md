# Synthetic Tor test peers

Shared only by Go tests. No sockets or participant data.

- `link.go`: Sign ephemeral certificates and reply to the initial TLS negotiation.
- `directory.go`: Create a signed synthetic directory and return independent pins.
- `circuit.go`: Observe three-hop cell transcripts and respond with synthetic relay data.
- `lab.go`: Generate disposable publications over a bounded set of in-memory peers.
