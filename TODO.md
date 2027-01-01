# libmyco

- [x] Declare the library and test source roots and languages in source-governance.yaml when adding code.
- [x] Set the test and compile argument lists in pipeline.yaml once the toolchain is chosen.

- [x] M02. Exercise offline publishing credentials and encrypted recovery.
- [x] M05a. Store and verify offline raw CIDv1 blocks.
- [x] M06a and M06c. Verify local signed feed generation and XSLT.
- [?] M05b. Scheduled publication, installed device authentication and verified block transfer pass together in isolation. Limited multistream-select and Yamux negotiation pass. Independent and live verification pending.
- [?] M06b. Import revisions and retain archives offline. Signed name and provider queries pass through scheduled publication in isolation. Live lookup pending.
- [?] M07a and M07b. Local claims, quota, consent, service withdrawal and a scheduled transfer from a replica after publisher shutdown tested. Verify live tracking and traffic limits later.
- [?] M07c, M08a, M08b and M08c. Four stores and two manual routing caches verified offline. Scheduled announcements, discovery and transfers with three separate caches now pass through successive departures. Node lookups reject stale directory state. A fresh viewer validates RSS and XSLT from the last scheduled holder. Live lookup pending.
- [?] M08d. Iterative lookup and a signed update after starter withdrawal, partition and reader restart pass in isolation. Live joins, independent operators and churn evidence pending.
- [?] M03a. Confirmed a synthetic authenticated circuit and local XML response. Period credentials and encrypted descriptor verified. Encrypted guard sample survives restart. Isolated primary retry timing, weighted middle selection and node circuit retirement pass. Directory placement tested. Descriptor transfers tested. Transfers bound to signed replicas. Client introductions resolved from signed descriptors. Two-period uploads verified on owned links. Encrypted revision rollover verified. Integrated restart and publication pass on isolated streams. Automatic registration and bounded upload dispatch pass. Client replica, meeting and delivery selection pass. Matching over preauthenticated guards passes. Guard directory batches, pinned certificate retrieval and signed refresh pass. Pinned cold directory startup passes in isolation. Cold descriptor retrieval and scheduled service renewal pass in isolation. A private XML worker republishes after verified directory changes with a fresh local cache and source. Overlapping availability and live scheduling pending.
- [?] M04a. Isolated libp2p TLS proofs verified. Mutual device authentication required in the block trial. A private text crossed two synthetic onion paths. NAT pending.
- [?] M04b and M04c. Published RSS introductions, scheduled publication, service slots and suspension verified together on isolated circuits. A fixed Tox pair can exchange bounded frames on existing pipes. Native discovery and integration pending.
- [?] M09c. Scheduled relay replacement passes with known peers. A changed DHT key needs fresh independent authorization. Cold routing key discovery remains open.
- [?] M09a, M09b, M10a and M10b. Independent Tox identities and durable blocking tested. Isolated handshake, paired relay and authenticated receipt pass. A published one-shot onion relay carries private text and an acknowledged receipt with prearranged routing keys. Opt-in indicators pass between isolated nodes. File acceptance, cancellation and verification pass.
- [?] M11a and M11b. Synthetic recordings verified offline. Live delivery pending.
- [?] M12a. Fixed roster exchange passes offline. Provisioning and live compatibility remain open.
- [?] M12b. Single encrypted packet and receipt verified offline. Secure provisioning and live trials pending.
- [?] M13. Offline public operations checked across processes. Relay acknowledgment failure and recovery tested. Bootstrap checks exported operation coverage. The consumer waits for verified feed changes without polling and recovers after slow reads. Repeated isolated shutdown measured. Repeat after M08b and M09b have live transports.
- [ ] Independent trials. Obtain a consenting lab topology and independent peer implementations. Run only after the applicable isolation checks.
- [?] M03b. Bootstrap enforces socket denial on offline tests and the consumer. Isolated route policy and retry bounds pass. IPFS and Tox transactions pass through simulated third-party paths. Pre-attachment cancellation, interrupted encrypted writes and loss of a separate synthetic guard verified. The offline launcher rejects inherited sockets. Verify outages and runtime isolation before any public traffic. Never enable local exit operation.
