# Directory-only descriptor transfer

M03a, NET-001, NET-002, NET-003 and SEC-001. Two more isolated TLS links
carry a signed descriptor before the four-circuit rendezvous. Inspect the
empty BEGIN_DIR command and both fixed HTTP requests at the synthetic
terminal. Only encrypted descriptor bytes move between the two fixtures.
No destination, proxy, listener or dial operation. The test selects an
HSDir explicitly. Binding to replica selection remains open.

The chunked HTTP/1.0 case initially passed the generic parser because it
discarded the header. A bounded status and header check now rejects that
case, redirection, unsupported coding, truncation and appended bytes.
Test cancellation, peer closure, wrong stream, invalid body, circuit reuse
and 50 fragments. Keep these trials below normal flow control thresholds.

Linux amd64 bootstrap `20270101T001103.241501Z` passed governance, vet,
tests, races, benchmark, CGO-free build and execution. Four additional race
runs, minimum Go tests and socket-denied packages and consumer passed.
2,447/2,474 (98.91%). All transfer statements reached. The same 27 missed
statements remain, including the service error return at the shared data
writer call. Consumer 4,976,955 bytes, control 1,821,735 bytes.
