# Public Go package

This directory owns the offline node lifecycle and separate publishing and onion credentials on Linux. The internal directory package tests Tor consensus authentication independently of the public API.

- `node_linux.go`: Open a node, claim an optional directory and signal shutdown.
- `node_test.go`: Check lifecycle, cancellation, contention, cleanup and allocations.
- `credentials_linux.go`: Generate, load, lock and transfer protected publishing keys.
- `storage_linux.go`: List and install credential records under the directory lock.
- `credentials_test.go`: Exercise offline recovery, key validation, corruption and shutdown.
- `storage_test.go`: Force filesystem errors and cancellation during account operations.
- `onion_linux.go`: Create and authenticate a separate offline v3 onion identity.
- `onion_test.go`: Check published address vectors, role separation and cancellation.
- `block_linux.go`: Store immutable raw CIDv1 objects with bounded, verified reads and imports.
- `block_test.go`: Verify CID fixtures, limits, restart, contention and corruption rejection.
- `ipns_linux.go`: Derive stable Ed25519 IPNS names, encode and verify canonical v2 pointers.
- `ipns_test.go`: Compare an independent fixed IPNS record and test mutation, malformed encoding and expiry.
- `feed_linux.go`: Render and validate the bounded local RSS profile.
- `stylesheet_linux.go`: Provide a local XSLT presentation without external resource loads.
- `publication_linux.go`: Build UnixFS feed roots, persist signed revisions and check replica imports.
- `publication_test.go`: Check publication handoff, corrupted state, archive continuity and cancellation.
- `feed_test.go`: Check RSS bounds, profile fields and safe stylesheet behavior.
- `budget_linux.go`: Account for unique managed file bytes and preflight multi-block writes.
- `retention_linux.go`: Persist separate subscription and archive claims with explicit historical cleanup.
- `sharing_linux.go`: Hold grants for exact verified revisions during an unlocked session.
- `retention_test.go`: Verify independent grants, claim persistence, cleanup and storage exhaustion.
- `document_linux.go`: Select XML for exact approved profile and stylesheet requests offline.
- `document_test.go`: Verify the approved read-only path and empty rejection results.
- `guards_linux.go`: Pin an offline authority set and persist an encrypted guard sample and consensus checkpoint.
- `guards_test.go`: Reject altered guard state, substitutions, canceled writes and missing files.
- `peers_linux.go`: List explicitly public onion introductions and validate bounded RSS without dialing.
- `peers_test.go`: Check introduction scope, withdrawal, expiry, canonical formatting and resource bounds.
- `exchange_linux.go`: Encode one-CID Bitswap messages and limit replies to approved publication blocks.
- `exchange_test.go`: Check wire bytes, grant scope, partial frames, mismatches, retry and quotas.
- `device_linux.go`: Protect and reopen independent installation keys for onion and IPFS identity.
- `peer_linux.go`: Load a protected installation key for a mutually pinned IPFS handshake.
- `peer_test.go`: Check mutual device proofs, substitution, expiration, role separation and cancellation.
- `routing_linux.go`: Frame and validate bounded IPNS and onion provider lookups and recover the verified feed leaf.
- `providers_linux.go`: Maintain temporary terminal routing answers for authenticated, approved provider announcements.
- `routing_test.go`: Exercise tampering, expiry, stale responses, withdrawal and terminal cache limits.
