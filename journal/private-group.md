# Fixed private groups

M12a and M13 partial. MSG-005 and API-002. Trial only, using the
[custom lossless extension](https://github.com/TokTok/c-toxcore/blob/master/toxcore/tox.h)
over authenticated Tox pairs. Four separate stores exchanged attributed
text. Three formed a fresh group during a partition. Stale injection and
decryption by the former member failed. All four rejoined with new sessions.
Tests also covered wrong roster, missing consent, cancellation, blocking,
retry revocation and backpressure. Per-author order uses existing sequence
checks. Provisioning, live delivery and native group interoperability
remain open. Participants must coordinate roster changes independently.

Linux amd64 bootstrap 20270101T004508.836862Z passed governance, vet,
tests, race, benchmark and CGO-free consumer. Minimum Go, four extra
race runs and socket-denied suites and consumer passed. 3,640/3,683
statements (98.83%), same 43 misses. Consumer 5,758,777 bytes, control
1,821,735 bytes.
