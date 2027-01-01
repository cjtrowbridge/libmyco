# Overlapping service descriptor uploads

M03a and M03b, NET-001 through NET-003 and SEC-001. The
[overlap and renewal rules](https://spec.torproject.org/rend-spec/deriving-keys.html)
drive a serial two-period batch. TestNET001BothPeriods registers distinct
introduction circuits, checks the two signed descriptors and sends them
to eight selected directories each on fresh three-hop circuits. A 503 on
the first POST left 15 receipts. One retry of the same bytes completed
the set and produced a renewal time between one and two hours later.

TestNET003PublicationBounds checks refused and duplicate registrations,
a retired owner, missing descriptors, cancellation, a five-minute deadline
and exhaustion after 32 failed attempts. Two descriptors of at most
20 KiB each, sixteen fixed targets and a receipt bitmap. These are
synthetic streams. A 200 status does not guarantee future retrieval.
Durable revisions, automatic dispatch and continuity of previous
introductions across directory changes remain open.

Bootstrap 20270101T014417.948798Z passed socket controls, coverage
4677/4726 (98.96%), race, build and consumer. Linux amd64 consumer
7,375,352 bytes versus 1,821,735 empty. Two focused race runs and
the minimum Go suites passed. The consumer does not yet dispatch
these internal uploads.
