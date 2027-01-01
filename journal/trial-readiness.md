# Trial readiness at 11b809b

Linux amd64, Go 1.26.12. The latest bootstrap passed under socket
denial with 4514/4557 instrumented library statements. Through M13
six rows are complete and 24 partial. There is no live trial result.

| Gate | Demonstrated | What remains |
| --- | --- | --- |
| M03a | Signed directory, guarded circuits, service and reader on isolated streams | Integrate directory acquisition, guard maintenance, descriptor scheduling and the node lifecycle. Compare against an independent implementation. |
| M03b | Kernel socket denial in offline tests, isolated destination and cancellation checks | Observe a functioning transport at both the circuit and OS boundaries, including retries and shutdown. Keep public use disabled. |
| M04 | Local participation, paired forwarding and suspension | Automatic participation with a working transport and independent peers behind separate NATs. |
| M05–M08 | Signed local publishing, grants, replicas, iterative withdrawal trial and isolated short transfers | Live updates and verified exchanges, resource measurements, independent starter withdrawal and churn. |
| M09–M12 | Paired relay replacement, message and media fixtures, experimental groups and mailbox | Native Tox routing key discovery, external compatibility and integration. A substitute needs a product decision. |
| M13 | Compiled package exercised through public operations and separate processes | Repeat supported flows through integrated transports after M08b and M09b. |

The [trial protocol](../docs/TESTING.md#first-controlled-trial) describes
the independent roles and measurements. This checkout supplies neither
an independent operator inventory nor separate network access. A second
local process cannot validate NAT traversal or operator independence.
Use only non-secret lab aliases or a configuration location to arrange
access. No unaffiliated node is a substitute for a consenting test peer.
No private material or live traffic was used for this review.
