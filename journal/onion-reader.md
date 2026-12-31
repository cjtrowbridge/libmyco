# Restricted XML stream over isolated circuits

M03a, M03b and M07c remain partial. The [joined-circuit test](matched-circuits.md)
now carries an authenticated service stream through two simulated endpoints.
The real node supplied a multi-cell RSS feed and its stylesheet. Each
matched its granted local bytes. After withdrawal a new request got an
empty 404. Addressed, flagged and wrong-port streams failed before lookup.
CONNECT, absolute URLs, writes, transfer encoding, oversized headers and
pipelining did not dispatch a lookup. A stalled service stopped on cancellation.

Linux amd64 Bootstrap `20261231T235450.161032Z` passed governance, vet,
tests, race, benchmark, CGO-disabled compile and consumer execution.
Four additional race runs and minimum Go tests passed. Coverage 1,971/1,992
(98.95%). In addition to the prior seventeen defensive statements, two
write-error returns and two fragmented request exhaustion or framing
returns were not forced. The consumer still measures 3,962,103 bytes
versus 1,821,735 empty. The channel is only exercised in library tests.

A disposable Linux seccomp launcher killed a socket creation control with
SIGSYS. Under the same deny policy all CGO-disabled Go package tests and
the separate consumer passed. The policy blocked socket and socketpair,
connect, bind, listen, accept, network send/receive and io_uring_setup.
This covers the tested offline process. It cannot qualify production
routing, traffic budgets, Tor Browser, live outage or any exit behavior.
