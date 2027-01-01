# Delayed text across non-overlapping node lifetimes

M12b and M13 partial. MSG-006, SEC-002 and API-002. A volunteer retained
one encrypted packet in RAM. Only endpoints received the random grant.
The compiled consumer closed the recipient before sealing, closed the
sender before pickup, restarted the recipient and recovered the receipt
without a second display. Storage did not pass receipt verification.
Private provisioning was simulated. No live traffic or native Tox mailbox.

Checks covered 24-hour bounds, tampering, oversize, duplicate deposit,
single-use enforcement, expired and revoked grants, contact blocking,
malformed storage, cancellation during writes and failed acceptance.
Authenticated local records can still be rolled back by a host. A crash
between durable acceptance and display can lose a message.

Linux amd64 bootstrap 20270101T004815.015679Z passed governance, vet,
tests, races, benchmark and CGO-free consumer. Four extra public package
race runs, minimum Go and socket-denied suites and consumer passed.
3,764/3,807 statements (98.87%), same 43 misses. Consumer 5,792,768
bytes, control 1,821,735 bytes.
