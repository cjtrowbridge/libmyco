# Pinned directory startup

M03a M03b NET-001 NET-002 NET-003 SEC-001 RES-001. Two isolated peers now bootstrap from local authority fingerprints and a separately supplied synthetic relay identity, IP and circuit key. Each authenticates dedicated first hops for the consensus and certificate bundle. Guard selection, certificate validation, quorum and durable checkpointing remain the same as offline initialization. Failed retrieval creates no checkpoint. Returning nodes authenticate local state first. A second initialization, active guard bypass and rollback all failed. No node lock is held while waiting for TLS. Suspension, close and concurrent offline installation interrupted stalled links.

Bootstrap 20270101T022002.424377Z passed socket denial, race, compile and external consumer. Coverage 5687/5799 including fixtures (98.07%) and 5317/5402 library (98.43%). Consumer 7,389,261 bytes, empty 1,821,735. Two additional focused race repetitions and Go 1.24 suite passed. The early error from a closed or suspended node uses the common serving check. Lower link tests cover authentication and interrupted handshake errors.

The fixture supplies trust inputs, a primary descriptor and isolated streams. Live seed selection, distribution, availability and independent network tests remain open.
