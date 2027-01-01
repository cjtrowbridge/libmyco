# Relay receipts through the compiled package

M13 / M09b, API-002 and MSG-002. The external module uses its existing
x/crypto version directly in a test peer following the
[Tox TCP handshake and framing](https://toktok.ltd/spec). Each route has
its own ID. After reflected handshake rejection, a new exchange reaches
the recipient but corrupting the final frame leaves the sender without
confirmation. A fresh session delivers a different text and acknowledges
it. No automatic retry, cross-session deduplication, external relay or
network compatibility is inferred. The fixture has no socket or dialer.

Bootstrap 20270101T012541.023365Z passed including race, socket controls,
4396/4436 statements (99.10%), and a 6,286,757 byte pure Go consumer,
16,728 bytes above the prior fixture and 4,465,022 over empty. The
minimum Go consumer and a separate race consumer passed under socket
denial. Instrumenting ./consumer and github.com/cjtrowbridge/libmyco/myco
in the tests module with go build -cover and merging child profiles via
go tool covdata textfmt showed hits in 90/90 exported functions and methods
and 1848/2293 public package statements. The full suites cover additional
branches. Ten runs without display or session variables took 128–240 ms,
median 182 ms. Maximum child RSS including the launcher was 13,200 KiB.
These are local fixture measurements, excluding transport startup.
