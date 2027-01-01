# Isolated onion client

M03a M03b M04c NET-001 NET-002 NET-003 DSC-003. The two-node peer exchange now uses a local onion address and three automatically selected circuits. The selected signed directory supplies one stored upload. The authenticated introduction and locally drawn HSRend endpoint pass the existing separation and guarded path checks. The test supplies one eligible meeting relay so the host can prepare it independently. Reading hints opens no further streams.

Missing streams, invalid descriptors, a busy or canceled reader, delivery refusal and a retired directory all fail without a client circuit. The reader remembers a digest of the exact descriptor at each latest period and revision in memory. It accepts an identical signed repeat, rejects conflicting bytes and rollback, and allows lower counters only on period advance. No durable reader state or public network use.

Bootstrap 20270101T020416.215848Z passed socket denial, race, build and external consumer. 5311/5401 including fixtures (98.33%), 4999/5067 library (98.66%). Consumer 7,385,437 bytes, empty 1,821,735. Two additional race repetitions and the Go 1.24 suite passed. Uncovered client branches include guard changes between checks and propagation of selection, reservation and request failures tested in lower layers. No independent interoperability or automatic service matching result.
