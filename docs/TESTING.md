# Verification

**Owns** test methods, acceptable evidence and release decisions. M01 runs local lifecycle, contention, cleanup, race and consumer checks.
The network and release procedures below remain future work.

A future harness may dwarf the library. Keep its clocks, fixtures, network
controls, instrumentation and large data sets outside production artifacts.

## Evidence

For each changed requirement, choose the smallest test that could disprove the
claim. Add a complete consumer path when a boundary is crossed. Identify the
observable outcome before implementation. Include normal, adverse and recovery
cases. Reproduce defects before fixing them and keep the smallest regression
case. Review uncovered branches, especially errors. Line coverage cannot tell
us whether we asked the right question.

Use the same ID in the plan and the test name or fixture metadata. Record one
result per claimed combination of requirement, version, environment and method.
A plan or journal can record results in a compact table like this example.

| Requirement | Case and environment | Expected observation | Actual and evidence | Verdict |
| --- | --- | --- | --- | --- |
| REP-003 | Offline handoff, local simulation, seed 42 | Fourth reader verifies Alice's bytes through Charlie alone | No implementation yet | Untested |
| NET-003 | Tor stops during retrieval | Bounded failure, local read works, no fallback dial | No implementation yet | Untested |

Record revision, command, toolchain, flags, platform, workload, limits, clock
and seed as relevant. Include an independent observation, comparison threshold,
result, sanitized evidence location and limitations. Keep raw reports local.
Never include credentials, live peer identities, private messages or subscription
lists in a committed fixture. Use synthetic data and disposable identities.

* **Pass** requires all stated observations in the named environment.
* **Fail** blocks the affected claim until corrected and rerun.
* **Blocked**, **skipped** and **untested** remain open with the missing
  prerequisite recorded. Preserve an intermittent failure and its seed.
* **Unsupported** requires an explicit scope decision. A negative research
  finding can close a study while the feature remains unavailable.

A reviewer should be able to go from a roadmap row to its requirement,
procedure, named test and result, then identify any gaps without guessing.

### Generated cases

Use property-based tests where the possible orderings exceed a useful set of
examples. Start with a small independent model of accepted versions, local
pins and grants. Generate bounded sequences of follow, publish, withdraw,
reorder, disconnect and restart. After each event, compare observable state to
the model. A late record cannot reduce the accepted sequence. Repeating a
follow cannot double retained bytes. Withdrawing the last grant must stop
new serves. Shrink any failing trace and replay it deterministically in the
ordinary regression suite. Add this machinery only as the behaviors appear.

## Documentation

The following is the check specification. A permanent bootstrap validator is
future work. Until then, use a local scan and a human reading pass.

1. Enumerate the eight governing files from the root index. For each file
   extract local Markdown links outside code, resolve paths relative to the
   source, normalize fragments against rendered heading IDs, and check spelling,
   case and target existence. Reject ignored reference paths, private files,
   absolute workstation paths and ambiguous anchors. Check pinned framework
   links in an initialized checkout. Check external sources separately.
2. Each cross-file link between governing documents adds a directed edge.
   Walk from the root. Require every document to be reached. With a visiting
   set, report the complete path on re-entry. Shared descendants are fine.
   Reject upward links even when labeled “back”. Same-file headings are local
   navigation. Config files, external sources and historical evidence are leaves
   outside the authority graph.
3. Collect canonical requirement rows by ID, enforce uniqueness, require a
   verification anchor per row, compare the defined and roadmap ID sets, check
   all other ID references and verify milestone prerequisites are acyclic.
   Exercise a checker with a broken anchor, orphan, duplicate, cycle, missing
   mapping and a valid shared child.
4. Read from each entry point without chat history or local reference code.
   Locate the next task, a prohibited behavior, a budget and what to do if an
   experiment fails. Check that a reader can tell what is proposed, what
   works and what still lacks evidence. Resolve contradictory definitions by
   editing the owner. A structural pass cannot establish semantic agreement.

## Consumer and build

The current smoke checks are `python3 scripts/bootstrap.py --check` and
`python3 scripts/bootstrap.py --run` after setup. Verify a missing prerequisite
without mutating it, idempotent repair in a disposable checkout, one execution
per launch, nonzero propagation and Ctrl+C exit 130. With temporary commands
observe source check → tests → source check → compile. Inject a failing test and separately
a source violation. A marker written by the compiler must be absent both times.
An empty command slot must fail configuration.

Use standard Go tools. Run formatting and
static analysis, deterministic unit and integration tests, stored fuzz
regressions, source checks before building, then a CGO-disabled build of an
external consumer. Record the actual toolchain and commands. Test a clean
checkout without access to development reference folders, list the production
dependency graph, and run the result offline without build tooling or daemons.
Test-only dependencies must be absent from the shipping graph. A supported
race-detector build may require a separate toolchain configuration.

Exercise invalid settings, simultaneous open of one data directory, startup
failure halfway through, a slow or absent event consumer, cancellation during
work, repeated close and reopen. Check resources after each failure. For
Myco, implement the same small interaction in a second module using published
documentation alone. Inspect imports, data access and network privileges.

## Identity and trust

Use published good and invalid fixtures for selected standard formats and an
independent verifier. Test first start, offline reopen, wrong profile, lost
unlock material, corrupt storage, interrupted writes, stale authorization,
a different signer and a valid signature attached to the wrong object or
audience. Check that the previous state survives. Exercise key backup, rotation,
revocation and loss according to the adopted policy, including unsupported paths.

Construct a table of actors and operations. Try the owner, authorized reader,
cache, transit peer, stranger and revoked device against each public and
private operation. Inspect what the intermediary actually receives. Duplicate
a request and verify one effect. Use known synthetic markers to check logs,
errors, traces, persisted diagnostics and default outbound behavior. Review the
data flow manually as well. Absence of a marker alone cannot establish privacy.

## Network boundary

Use an isolated test environment with outbound traffic denied by default.
Record attempted destinations at the OS boundary as well as at the application
transport. Record DNS separately. Inventory allowed Tor bootstrap and relay
activity for the exact build. Check transport configuration and circuit roles
inside the implementation too. Socket traces alone cannot distinguish an exit
circuit inside Tor from an onion connection.

Run startup, discovery, feed ingestion, object fetch, redirects, messaging,
calls, retry and shutdown. Supply valid onion peers, arbitrary hostnames, IP
literals, unsupported address forms, malicious feed links and alternate peer
hints. Expect only authorized onion application sessions. Test unavailable Tor
before open, mid-transfer and after a network change. Count attempted
connections even if the sandbox refused them. Reject unexplained attempts.
Review exposed APIs, listeners, default transports and build options for
proxying or bypasses. Confirm verified local reads during the outage.

After controlled tests, introduce two consenting test nodes behind separate
NATs with no manual inbound rule. Verify both identities, exchange synthetic
data, suspend a device and reconnect. Repeat with stale and empty introductions.
Use only owned peers and modest traffic for live trials. Keep load testing in
isolation. Report observed configurations and limits of the guarantee.

## Objects and feeds

Build a small corpus with two publishers, shared bytes, empty and maximum-size
objects, an enclosure, revisions, a correction and a retraction. Validate with
an independent parser or published vectors in both directions. Test a supported
profile and an explicitly unsupported version. Check original bytes, content
ID, author, item identity, record sequence, validity and selected retention.

With a controlled clock, reorder updates, replay an old one, present two targets
at the same sequence, expire a record during disconnection and introduce clock
uncertainty. Verify no silent rollback or false current label. Retry with a
valid newer record. Distinguish an unresolved name from a readable archive.

Interrupt each persistence boundary. Inject short reads, mismatched lengths,
disk full and failure before final commit. Reopen and compare the last
verified state, temporary bytes and reservations. Exercise malformed XML and
media, external references, deep nesting and oversize decoded input. Fuzz
bounded parsers and generated event sequences. Keep seeds for any panic,
unbounded work, unintended fetch or invalid state transition.

## Replication and discovery

Start with a small deterministic simulation using a controlled clock, links
that can drop, delay, reorder or duplicate deliveries, and isolated stores.
Give each node only its declared knowledge. No shared global provider index
unless that index is itself the mechanism under test. Record seed and event
trace. Repeat the important path with separate processes and real onion peers.

1. Alice publishes version 1. Bob follows, verifies, pins and opts into serving.
   Compare to a follower who declines serving. Confirm what each advertises.
2. Stop Alice completely. Start Charlie with an empty cache, a trusted feed ID
   and independent network entry. No address for Bob or direct object location.
   Observe discovery, transfer, provenance and successful independent verification.
3. Charlie elects to serve. Stop Bob. A fresh fourth reader must now obtain the
   same publication through Charlie. Check actual source and bytes. Prior local
   reads cannot satisfy this test.
4. Repeat without any willing reachable provider. Expect bounded unavailability.
   Expire the record and distinguish an archive from a valid last-known record.
5. Partition the network. Publish version 2, restart a subscriber, heal the
   partition and deliver version 1 late. Check convergence to the valid update.
   Test equal-sequence disagreement separately.
6. Share one object across two feeds and a manual pin. Unfollow one, withdraw
   serving, reduce the budget and fill the disk during a new transfer. Verify
   independent claims, accounting, announced availability and recovery. Test
   retraction without promising erasure of copies held by others.

Vary population and simultaneous outages. Track lookup attempts, delay,
transfer volume, storage, stale results and progress of an unrelated reader
while one peer stalls. State the assumptions under which convergence is expected.

## Communication

Run two independent clients and a third unauthorized observer or intermediary.
For each behavior record peer implementation, version, enabled transports,
tested direction, authorization, cancellation and actual observations.
Separate local feature tests, independent wire fixtures and a real peer exchange.

* Accept, refuse, block and restart. Exercise opt-in presence and typing,
  inactivity and disconnect. Confirm no stale indicator remains beyond its limit.
* Delay, duplicate and reorder messages and confirmations. Disconnect after
  sending but before acknowledgment. Check recipient count and sender status.
  Expire stored ciphertext and attempt delivery to a revoked recipient.
* Decline an attachment, attempt an unsafe filename, collide with a local file,
  exhaust the budget and cancel mid-transfer. Verify the destination remains safe.
* Record and send short audio and video clips. Reject oversized decoded content,
  unavailable codecs and bad framing. Test cancellation and explicit playback.
* Join, leave and remove a member. Verify authorization for subsequent traffic
  across partition and rejoin. Test a former member with old state.
* For a claimed Tox profile, test each named function with an independent
  implementation under the same onion restrictions. Record unavailable paths
  as such. Never enable a forbidden transport to obtain a passing result.

## Live media

Before trials, declare the device class, participant count, codec profile,
duration, repetitions, acceptable delay distribution, dropout and freeze limits,
quality floor and resource ceilings. Choose thresholds from the intended use
and record them before observing results. Use consented synthetic media, check
clock error and distinguish round-trip from measured one-way latency.

Measure setup success, median and tail delay, jitter, intelligibility, stalls,
audio/video skew, CPU, memory, battery and bytes per participant. Compare quiet,
congested, delayed and interrupted paths. Check declined calls, mute, camera
stop, hangup and teardown by the last frame captured and sent. Scale group
size and one-to-many listeners independently. Test join, removal and overload.
Collect human judgments of conversational usability alongside the measurements.

Repeat representative calls on real onion paths. Passing a codec test or one
call proves little about service quality. Publish the tested envelope. If the
budget or quality floor fails, narrow the supported profile, defer or close the
experiment. Keep recorded messages available independently.

## Resource measurement

Measure a baseline and candidate on the same hardware, OS, toolchain, flags,
data set and network conditions. Separate cold and warm starts, collect
multiple samples and show spread. Record the interval, repetitions and expected
settling tolerance. Keep heavy profiling out of the timed run.

| Workload | Observe |
| --- | --- |
| Empty Go control, minimal importer and replication consumer | File bytes, incremental bytes, dependency count, startup and initialization allocations |
| Disconnected, connected idle and backgrounded | CPU time per interval, wakeups, resident memory, heap, workers, timers, sockets, power and traffic by purpose |
| Small post, large enclosure and many followers | Allocations per operation, throughput, tail latency, peak memory, writes and bytes sent per useful byte |
| Exactly below, at and above each limit | Temporary plus retained usage, queued work, rejections, fairness and return to service |
| Repeated open, failed open, cancel, close and long soak | Resource trend after settlement, leaked handles, stale workers and retained temporary data |

For concurrency changes, vary scheduling, run race detection where supported
and force shutdown while queues are full. Test slow readers and simultaneous
reservations. A flat average can conceal a peak violation. Compare the maximum
observed usage and inspect where each bound is enforced. Keep, revise or revert
an optimization based on measured benefit and regression evidence.

## Qualification

| When | Minimum useful checks |
| --- | --- |
| Every change | Relevant requirement cases, regression fixtures, documentation consistency and applicable source governance |
| Ordinary development build | Fast deterministic tests, static checks, representative integration and resource cases, blocking source gate and compilation |
| Before claiming a feature | Full positive, negative and recovery paths, dependency review, relevant race, fuzz, interoperability and real-environment checks |
| Release candidate | Extended fuzz and soak, larger simulations, independent review, clean builds, upgrades, real devices and supported platform matrix |

Rebuild from clean inputs twice and compare outputs under identical flags.
Explain differences before claiming reproducibility. Upgrade a copy of each
supported prior profile, interrupt migration and recover. Test an unsupported
profile and preserve the original. Verify identity, pins, subscriptions,
settings and readable data. Rehearse recovery before touching existing data.

Report cross-compilation, emulator runs, physical-device checks and independent
audit separately. Scope a review to the shipped revision and changes since the
last one. Record each finding, disposition, responsible party and retest.
Do not qualify a release with unresolved violations of its commitments. List
deferred experiments separately so an unachievable media target cannot stall
an otherwise qualified publishing library.
