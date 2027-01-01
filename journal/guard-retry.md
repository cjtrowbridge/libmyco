# Primary retry experiment

M03a / NET-001. A serial builder checks three fixed sampled identities
against the current authenticated snapshot before writing to a supplied
pipe. TestNET001PrimarySchedule checks six, 96 and 168 hour transitions
from the [Tor schedule](https://spec.torproject.org/guard-spec/appendices.html).
TestNET001PrimaryRetry exercises rejection of invalid paths, cancellation,
changing indexes, exhaustion and exact recovery. The first authenticated
hop clears its timer even when a later extension fails. No extra identities
are sampled. No network use or parallel guard scheduling is implied.

An initial race run exposed the fixture closing its pipe before the
successful client cleared its deadline. Holding the endpoint through the
return of Build passed twelve repeated primary race runs. Bootstrap
20270101T012358.160634Z then passed socket controls, 4396/4436 statements
(99.10%), race, build and the 6,270,029 byte external consumer (1,821,735
empty). Two further focused race runs and the minimum Go suite passed.
Retry state is in memory only. Persistent guard confirmation, retirement,
nonprimary fallback and live integration remain open.
