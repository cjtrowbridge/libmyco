# Durable onion descriptor revisions

M03a, NET-001, ID-002 and SEC-001. Reserve two independently initialized
[revision counters](https://spec.torproject.org/rend-spec/hsdesc-outer.html)
before signing, only for signed upload periods in the current node.
The first reservation replaces the authenticated version 1 record with
version 2, adding 24 encrypted bytes under the original local key. The
public onion address stays identical. Old builds reject the larger record.
Restoring an earlier complete file or cloning a service is outside the
single-writer guarantee. No public operation triggers publication yet.

TestNET001OnionRevisions checked a canceled upgrade and update, restart,
carryover, corruption, missing data and rollback refusal. Sixteen concurrent
reservations produced unique values. Overflow and invalid rotation inputs
failed closed. Preparation refuses a busy registration without waiting
under the node lock. The successful durable reservation and the two-period
upload were tested separately. The combined success path through
preparePublication remains unverified. API-002 covers ordinary onion
identity use, with no external service claim.

Bootstrap 20270101T014718.389925Z passed socket controls, race, build,
consumer and 4763/4821 statements (98.80%). Two focused race runs,
minimum Go suites and a separate race consumer passed. Instrumentation
hit 93/93 public operations and 1922/2454 statements in the public package.
Linux amd64 binary 7,385,421 bytes (10,069 more than before) versus
1,821,735 empty. Ten local runs took 195–292 ms, median 251 ms with
peak child RSS 14,184 KiB including the launcher.
