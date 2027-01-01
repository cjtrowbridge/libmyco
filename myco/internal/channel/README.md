# Offline Tor link tests

The internal client consumes a supplied stream. Tests use only in-memory
peers and disposable identities. There is no dialer or relay mode.

- `cert.go`: Check the responder's Ed25519 chain against an expected identity and TLS leaf.
- `link.go`: Negotiate an anonymous client link over a supplied connection with bounded work.
- `cert_test.go`: Exercise signature, extension, framing, role and expiry rejection.
- `link_test.go`: Verify in-memory TLS success, failure, interruption and client privacy.
- `ntor.go`: Verify the ntor-v3 client transcript and derive first-hop material.
- `create.go`: Exchange a single authenticated CREATE2 over a dedicated link.
- `create_test.go`: Compare independent fixture bytes and check failure paths over TLS.
- `extend.go`: Build two authenticated extensions with layered relay cells over a dedicated stream.
- `extend_test.go`: Exercise three synthetic endpoints over TLS, including corruption and shutdown.
- `chain_test.go`: Bind a synthetic signed directory and weighted guard sample to circuit establishment.
- `primary.go`: Limit first hop retries to three fixed sample members.
- `primary_test.go`: Check timed recovery and failure attribution without sockets.
- `control.go`: Register an ephemeral introduction or reserve a client rendezvous on a dedicated circuit.
- `control_test.go`: Verify the final-hop MAC, signature, cookie and denial of malformed acknowledgements.
- `hs.go`: Check encrypted service introductions, replay bounds and client rendezvous proofs.
- `hs_test.go`: Compare Tor hs-ntor vectors and reject replay, altered metadata and substitution.
- `meeting.go`: Exchange introductions and install the authenticated end-to-end virtual layer.
- `meeting_test.go`: Join four in-memory circuits and compare virtual keys in both directions.
- `reader.go`: Serve one short XML response on the fixed local service port with no forwarding.
- `reader_test.go`: Compare actual public feeds through isolated circuits and reject proxy requests.
- `period.go`: Derive blinded descriptor periods and sign only type 8 certificates.
- `period_test.go`: Check independent period data, signature verification, expiry and invalid key rejection.
- `envelope.go`: Seal and authenticate the two bounded public service descriptor layers.
- `descriptor.go`: Bind a signed v3 descriptor to a period and a directory-approved introduction point.
- `resolve.go`: Resolve the signed introduction against the authenticated relay directory.
- `resolve_test.go`: Reject unknown, expired and substituted introductions.
- `descriptor_test.go`: Check independent layer data, maximum revision, substitution and authenticated malformed content.
- `transfer.go`: Publish and fetch a bounded verified v3 descriptor over a dedicated directory stream.
- `transfer_test.go`: Exercise the two directory roles and deny malformed, incomplete and redirected transfers.
- `placement.go`: Bind descriptor operations to authenticated replica keys, endpoints, periods and time limits.
- `block.go`: Authenticate both device identities and exchange a single short block frame on the fixed virtual onion block port.
- `block_test.go`: Verify isolated multi-cell transfer, failure, retry, interruption and grant enforcement.
- `short.go`: Constrain short device and Tox streams to two fixed virtual ports and cell limits.
- `chat.go`: Accept a pinned relay pair or exchange one text on a joined onion circuit.
- `chat_test.go`: Check the inner and outer Tox handshakes, receipt, tampering and wrong destination on isolated circuits.
- `route.go`: Pin an initiating protocol client to one onion or eligible third-party TCP circuit across attempts.
- `route_test.go`: Check policy, onion pinning, denied destinations, retry limits, expiry and operation roles.
- `client.go`: Require a dedicated circuit and pinned destination before starting an authenticated client protocol.
- `client_test.go`: Simulate third-party stream replies for IPFS and Tox under a signed directory with no sockets.
- `routing_test.go`: Resolve a signed name and locate its willing replica over authenticated Kademlia streams.
- `withdrawal_test.go`: Separate relay replacement and rekeyed contact delivery from cold Tox discovery.
