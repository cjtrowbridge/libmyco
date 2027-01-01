# Suspension and temporary routing state

M03b, M04c and M13. NET-003, DSC-003, PRV-002 and API-002.
Directory-backed nodes drop introductions, native referrals, provider hints
and Tox sessions on suspension. TestDSC003Suspend checks new work refusal,
old handles, cancellation and local removal. TestNET003SuspendRace overlaps
changes and public reads with close. The external consumer reads a pinned
revision, revokes sharing during suspension and confirms the refusal sticks
until explicitly granted again. A router needs a fresh announcement to
resume discovery. Policy counts contain no peer or account identifiers.

Bootstrap 20270101T012747.444618Z passed including socket denial, race
tests and 4438/4480 statements (99.06%). The compiled consumer separately
exercises the grant count loop. Two focused race runs, minimum Go tests
and a separate race consumer passed. Merged instrumented consumer profiles
hit 92/92 exported operations and 1879/2337 public package statements.
The binary was 6,298,111 bytes, 11,354 more than before and 4,476,376
over empty. Ten offline runs took 132–248 ms, median 175 ms and peak
child RSS 13,396 KiB including launcher overhead.

This serializes node operations. It cannot revoke returned data, stop a
caller-owned lookup or prove automatic live transport suspension. Local
key access and offline processing remain available. No dialer, listener,
proxy, exit or background process was introduced.
