# Guard restart continuity

M03a partial, NET-001, NET-003, SEC-001, PRV-001 and TST-002. Synthetic
signed directory inputs exercise restart, canceled refresh after verification
and staging, newer epoch, rollback and recovery. Local tests cover changed
pins, key, symlink, missing or corrupted file and failed rename. At most
468 bytes persist outside the public content budget. No re-selection on
failure, automatic rotation, network lookup or resistance to whole-disk rollback.

Linux amd64 bootstrap `20270101T000556.151079Z` passed governance, vet,
tests, races, benchmark and CGO-disabled consumer. Four additional channel
race runs, minimum Go tests and socket-denied package and consumer runs
passed. Set coverage now combines suites, rejecting inconsistent counts.
2,277 of 2,304 statements covered (98.83%). The previous 25 misses remain
plus a file read failure after successful stat and a first-use metadata
error other than absence. Both stop the operation before replacement.
Consumer grew from 3,962,103 to 4,970,566 bytes with directory verification,
certificate parsing and the synthetic signing fixture linked. Control remains
1,821,735 bytes. This measurement includes the harness.
