# Native lookup lifetime

M03b, M08a and M13. NET-003, DSC-002 and API-002. A DirectoryLookup
retains the current node and a pointer to the accepted consensus summary.
Every step checks the node under its lock, the same summary and signed
time bounds. No polling, timer or worker. Release old handles after use.
The standalone packet helper remains independent. Neither opens a socket
nor stops caller-owned I/O.

TestNET003DirectoryLookup verified no snapshot, unchanged refresh,
replacement, expiry bounds, suspension and close. The compiled withdrawal
trial now uses signed synthetic authority documents and separate local
installation keys. A pending reply failed after resume and identical
refresh. A returning client needed fresh verification after restart.
Returning and new readers both obtained the updated feed through native
referrals after withdrawal. This remains an in-memory peer simulation.

Bootstrap 20270101T013537.552672Z passed socket controls, race and
4542/4585 statements (99.06%). Two focused race runs, minimum Go
suites and a separate race consumer passed. The instrumented consumer
hit 93/93 exported operations and 1905/2365 public package statements.
Consumer 6,309,205 bytes, 10,705 above the prior fixture and 4,487,470
over empty. Ten offline runs took 205–298 ms, median 250 ms with maximum
child RSS 13,336 KiB including launcher overhead and synthetic authority
generation. No transport readiness or mobile cost is inferred.
