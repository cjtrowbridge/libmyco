# External consumer

- `main.go`: Open an offline node, observe its lifetime, close it and check shutdown.
- `credentials.go`: Exercise generation, restart, lock and portable restoration, installation-specific Peer IDs, v3 addresses and temporary public introductions.
- `blocks.go`: Check raw CID addressing, mismatch rejection and persistent block access.
- `publication.go`: Verify slow reader recovery, signed revision handoff, grants, pinning, quota and historical reads across isolated directories.
- `replicas.go`: Discover willing sources through independent routing caches and check one-CID frames, public XML and signed provenance after successive offline transfers.
- `directory.go`: Exercise synthetic directory initialization, restart, corruption and verified refresh.
- `public_directory_test.go`: Recheck the opt-in public seed capture through the packaged API under socket denial.
- `chat.go`: Exercise independent Tox identity, approval, handshake, text retry, typing, blocking and restart without publishing.
- `relay.go`: Test independent relay framing, file decisions, interrupted transfers, short recordings, approved provisioning, receipt damage and fresh session recovery.
- `file.go`: Require explicit acceptance and check private file transfer and interruption.
- `recording.go`: Send synthetic audio and video and compare decoded buffers after disconnection.
- `group.go`: Deliver private invitations and exercise four-party text, departure and fresh rejoin.
- `mail.go`: Transfer a one-use grant, volunteer-held packet and retry receipt through distinct pair sessions.
- `process.go`: Change the advertised contact during authenticated chat across independent processes, verify wakeups and reopen the earlier pin offline.
- `withdrawal.go`: Resolve and retrieve a new publication through native referrals after starter and publisher departure.
