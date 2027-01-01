# Circuit ownership at the directory boundary

M03a / M03b, NET-001 through NET-003. Node acceptance installs the
verified snapshot and saved primary guards after durable checkpointing.
Directory change, suspension and shutdown retire the node's transport.
TestNET003LinkOwner replaces a snapshot during a stalled first hop,
rejects a late timer, builds 16 synthetic three-hop circuits, rejects a
seventeenth before writing, releases a slot and interrupts established
links. TestNET003LinkExpiry checks automatic interruption. One timer
per active snapshot and one build at a time. No dialer or public stream
injection. The owner and public checkpoint tests are separate. No
live transport or automatic public service is claimed.

Moving public integration scenarios into channel_test removed the test
import cycle. The pre-change test name comparison found no lost cases.
TestNET001Checkpoint now independently checks the same synthetic signed
directory format across refresh and restart. The consumer's first vet
run identified missing transitive module metadata. Offline tidy in tests
added the already pinned Edwards25519 checksums. Module verification
passed and the compiled executable reports CGO disabled.

Bootstrap 20270101T014019.003965Z passed socket controls, coverage
4606/4650 (99.05%), race, build and consumer. The late success cleanup
branch after retirement remains uncovered. Two additional focused race
runs, minimum Go suites and a separate race consumer passed. Instrumented
runs hit 93/93 exported operations, 1905/2366 public package statements.
The Linux amd64 consumer grew by 1,066,091 bytes to 7,375,296 with the
transport package in its dependency graph. Empty was 1,821,735. Ten
offline runs took 175–301 ms, median 251 ms, peak child RSS 13,968 KiB
including the launcher. These use small synthetic snapshots and exclude
live transport overhead.
