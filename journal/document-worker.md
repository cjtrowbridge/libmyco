# Dual-period document worker

M03a M03b M04c NET-001 NET-002 NET-003 DSC-003 RES-001. Idle registered introduction reads were using the active handshake timeout. They now wait until the directory deadline or cancellation. Other control work retains the 15-second limit. Two slots serve independent registrations, prepare one primary each and replenish spent slots only on a local 15-second tick. A malformed request caused no additional acquisition. An explicit test tick replenished the single consumed slot. The first test canceled while the replacement handshake was still running. The revised test synchronizes with the next scheduler wait. The published peer test reads from one period and suspends the other while idle.

Bootstrap 20270101T022803.866581Z passed socket controls, race checks, build and external consumer. Coverage 5781/5893 including fixtures (98.10%) and 5401/5486 library (98.45%). Consumer 7,389,253 bytes, empty 1,821,735. Five targeted repetitions, two focused race repetitions and Go 1.24 suite passed. Remaining worker branches cover retirement between checks, unavailable primary and failed preparation. Lower-layer tests cover these conditions directly.

These private workers only use in-memory streams. Resource and sustained load measurements, automatic replacement at renewal, independent clients and live continuous operation remain open.
