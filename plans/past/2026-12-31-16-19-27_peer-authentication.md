---
plan_id: 2026-12-31-16-19-27_peer-authentication
title: Authenticate an independent installation Peer ID
summary: M04a partial for DSC-001, ID-002, SEC-001, NET-001 and NET-003.
status: past
created_at: 2026-12-31-16-19-27
---

# Authenticate an independent installation Peer ID

M04a partial for DSC-001, ID-002, SEC-001, NET-001 and NET-003. Authorized under the continuing M13 goal. Keep offline checks, independent protocols and the permanent local exit prohibition.

Key: `[ ]` pending task, `[x]` completed task, `[?]` needs validation, `[-]` closed task

- [x] Create or reopen a separate protected Ed25519 device key with a canonical IPFS Peer ID. Keep publisher, Tor and IPFS roles distinct.
- [x] Use the libp2p TLS 1.3 certificate profile with pinned mutual verification on isolated streams. Reject expired, malformed or substituted certificates, wrong roles and missing peer proof.
- [x] Exercise failure, restart, interruption and successful isolated authentication. Expose only device identity calls to the consumer. Keep live NAT and Tox trials pending.

[Evidence and limits](../../journal/peer-authentication.md)
