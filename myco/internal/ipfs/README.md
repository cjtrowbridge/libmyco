# IPFS identity

- `tls.go`: Require pinned mutual TLS 1.3 with separate libp2p device key proofs on existing streams.
- `tls_test.go`: Verify device signatures, certificate restrictions, protocol selection and identity substitution.
- `stream.go`: Negotiate TLS and one bounded Yamux stream for Bitswap or Kademlia.
- `stream_test.go`: Verify fixed negotiation bytes, protocol mismatch, stream framing, limits and shutdown.
