# Verification

**Owns** test methods, acceptable evidence and release decisions. M02 runs local lifecycle, credential, race and consumer checks.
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

### Statement coverage

Bootstrap measures instrumented Go statements in `./myco/...` with
`-coverpkg=./myco/...` and `-coverprofile`. Merge repeated set-mode blocks by
file and source range across suites. Require matching statement counts and
count each block once, covered if any suite hit it.
Compare the exact total with 95% before rounding. When Go includes shared
`testdata` helpers, require the same threshold independently for library
statements outside `testdata`. A fixture-only profile must fail. Missing, empty or
malformed profiles fail the run. The race tests, lifecycle benchmark,
Python tooling and external consumer are separate checks. They do not
inflate this number or add instrumentation to the shipped library.

The separate [consumer check](../journal/consumer-gate.md) builds a
temporary program with Go coverage for `./consumer` and the public
`myco` package. Run it through the same offline launcher and merge
child process profiles with `go tool covdata textfmt`. Compare the
public package's exported functions and methods against the library
profile by file, line and name. Missing evidence, extra entries or a
zero hit fail the stage. Inspect `consumer.out` and
`consumer-functions.txt` in the run report directory. This is an
execution check. It can count an indirect call and cannot establish
that a result or an adverse case was checked. Keep scenario assertions
and trace review separate. Measure binary size on the ordinary build.

Inspect `reports/<timestamp>/coverage.out` and the uncovered ranges in
`run.md`. For a function breakdown use `go tool cover -func=PATH` with the
profile path. Review each missed block and document its cause, impact and
any required follow-up. Revisit explanations when toolchains or code change.

Require full coverage of reachable security-critical statements. Reviewers
must also check every implemented requirement against its acceptance tests,
every public operation against behavioral tests and every known regression
against a permanent case. These are review obligations. A high statement
count cannot establish branch coverage, correct assertions or security.
Do not delete defensive checks or change cryptographic inputs to improve a
score. Keep any untested reachable critical path open.

For the offline milestones, check the following evidence alongside the profile and
[initial coverage review](../journal/coverage.md) and the
[expanded profile review](../journal/reader-failures.md).

| Scope | Behavioral evidence |
| --- | --- |
| Open, Done, Close | `TestAPI001Defaults`, `TestAPI001Rejected`, `TestAPI001ConcurrentClose` and `TestRES002RepeatedOwnership` |
| GenerateCredentials, Accounts, LoadAccount, LockAccount | `TestManyAccounts`, `TestCredentialRejection`, `TestID001InterruptedLoad` and `TestSEC001InvalidDescriptors` |
| ExportCredentials, ImportCredentials | `TestCredentialContinuity`, `TestPortableEnvelope` and `TestIndependentExport` |
| Storage and lifecycle failures | `TestStagedWriteAndRestart`, `TestID001RecordIOFailures`, `TestPRV001UnreadableDirectory` and `TestCredentialCloseRace` |
| CreateOnionIdentity, OnionAddress | `TestNET001OnionVectors`, `TestID002OnionIsolation` and `TestNET003OfflineOnionCancellation` |
| Build threshold and failure propagation | `CoverageTests` and the compiled external consumer |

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

When changing the development compiler, check `go version` at the root
and in `tests/`. Verify both artifact versions with `go version -m`.
Repeat package tests and the separate consumer build with an installed
minimum-series compiler using `GOTOOLCHAIN=local`. Keep those artifacts
separate. Compare both consumer and empty control byte counts and recheck
all uncovered standard-library error paths on the new toolchain.

Use standard Go tools. Run formatting and
static analysis, deterministic unit and integration tests, stored fuzz
regressions, source checks before building, then a CGO-disabled build of an
external consumer. Record the actual toolchain and commands. Test a clean
checkout without access to development reference folders, list the production
dependency graph, and run the result offline without build tooling or daemons.
The [clean build](../journal/offline-qualification.md) needs the tracked
Git index and the pinned framework checkout for source governance. Start
with an empty Go build cache, allow the pinned toolchain and preverified
modules, disable downloads and compare both ordinary binaries byte for
byte against the same revision. Remove development tools from PATH
during filtered execution.
Test-only dependencies must be absent from the shipping graph. A supported
race-detector build may require a separate toolchain configuration.

Exercise invalid settings, simultaneous open of one data directory, startup
failure halfway through, a slow or absent event consumer, cancellation during
work, repeated close and reopen. Check resources after each failure.

Use `tests/consumer/main.go` in the separate `tests/go.mod` module as
minimal packaging boilerplate. It checks lifecycle, credential isolation, restart and recovery.
Extend coverage with each milestone. Keep orchestration and fixtures in
tests. Build against the checkout, run the resulting program and propagate
failures through its exit status. Use public calls and observable state.
Never import internals, inspect private storage to prove a result or
substitute a mock library.

At M13 map each supported feature to success, failure and recovery checks.
Start independent processes with isolated data roots. Exercise delivery and
synchronization without UI polling. Slow or stop event consumption,
disconnect peers, restart and inspect durable state. Run local scenarios
without a display, OS keyring, sibling app or public network. Keep live
transport trials separate. Record which operations
[myco-app](https://github.com/cjtrowbridge/myco-app) independently reproduces
when integrated. A successful app build alone proves no library behavior.

Use `TestAPI002PublicationWatch`, `TestAPI002NoticeRace` and
`TestREP003ScheduledReplica` for [publication notifications](../journal/publication-notice.md).
Register before reading. Check that concurrent observers see the new
revision or a closed signal. Pause consumption across several commits.
Observe pruning, canceled writes, duplicates, interrupted transfers and
shutdown. In the compiled reader, watch before processing incoming bytes.
A failed import must leave the signal open. On retry, resolve the signed
publication after notification without polling or waiting on the importer.

The [process trial](../journal/headless-processes.md) runs in the default
bootstrap. A reader starts the same compiled binary as an isolated author,
exchanges public snapshots and private packets through bounded anonymous
pipes and waits for shutdown. A fresh process reopens the reader's store
offline. No fixture uses the sibling app. Run from the root with
`python3 scripts/bootstrap.py --run`. A child error fails the parent.

| Supported offline path | Success | Failure and recovery |
| --- | --- | --- |
| [Lifecycle and combined use](../tests/consumer/process.go) | Distinct stores, signed feed and encrypted conversation | Cancel open, reject damaged RSS, retry, pause acknowledgments, independently lock each identity, reopen and release pins |
| [Credentials and introductions](../tests/consumer/credentials.go) | Generate, list, load, recover, display peers | Wrong key, corrupt backup and duplicate hint rejected, restore and withdraw |
| [Tor directory](../tests/consumer/directory.go) | Initialize and reopen checkpoint | Reject damaged consensus and refresh with the authenticated one |
| [Blocks](../tests/consumer/blocks.go) | Import and read an exact CID | Refuse quota excess and mismatch, reopen and import correctly |
| [Signed revisions](../tests/consumer/publication.go) | Follow, pin, share and read history | Reject rollback, retain protected version, unpin and prune |
| [Routing and XML](../tests/consumer/replicas.go) | Four copies, two caches, matching feed and style | Reject short block, retry, withdraw a source, resolve via survivor, revoke sharing |
| [Starter withdrawal](../tests/consumer/withdrawal.go) | Resolve through referrals after the original nodes depart | Check new and returning readers, remove provider availability |
| [Relay clients](../tests/consumer/relay.go) | Different route IDs, recipient text and sender receipt | Reject reflected handshake and corrupted final receipt, send a different text on fresh sessions |
| [Private chat](../tests/consumer/chat.go) | Confirm sessions, text, typing and presence | Drop receipt, retry once, check opt-in, withdrawal and persistent block |
| [Files](../tests/consumer/file.go) and [clips](../tests/consumer/recording.go) | Transfer, verify and access after close | Refuse unsafe names, malformed clips and offers, cancel then complete |
| [Group](../tests/consumer/group.go) | Attribute messages to the current roster | Reject stale state, exclude a member then rejoin |
| [Delayed text](../tests/consumer/mail.go) | Accept across disjoint lifetimes | Reject storage as receipt, replay after restart without repeat display, discard |

The [relay run](../journal/consumer-relay.md) exercises both ends of a
single text exchange using an in-memory fixture based on the
[Tox protocol](https://toktok.ltd/spec). A damaged final frame leaves
delivery uncertain even after the receiving client displays the text.
Never count this as evidence of automatic retry across sessions.

The consumer exercises the public library surface. Internal synthetic
circuits and unattached protocol components require their own tests.
Only claim network integration after the live dependencies pass.

## Identity and trust

From the compiled consumer, open an empty node and confirm no implicit
account. Generate two synthetic accounts explicitly, enumerate and load
them, then verify account selection cannot redirect signing between them.
Close, reopen offline and compare identities. Restore one protected export
on a fresh device without its original OS credentials. Verify the receiving
device keeps its own identity and the other account stays absent. Try a
wrong secret, missing credentials and damaged imports. Confirm no prompts,
secret disclosure, silent replacement or change to other accounts.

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

## Post-quantum migration

Recheck current specifications and independent implementations before any
prototype. Record which versions accept each key type and verify each
operation. Separate results for stock clients and upgraded Myco clients.
If support is missing, record the blocking format or protocol requirement.

For supported paths, use reviewed libraries and published test vectors.
Rehearse initial trust, key rotation, interrupted migration and recovery.
Test a substituted key, missing signature, stale binding and legacy peer.
A client requiring stronger protection must report failure before accepting
an update or sending a private message under weaker protection. Compare
binary size, memory, CPU time and wire bytes against the existing profile
on the same device. Report signature verification and session establishment
independently.

## Protocol isolation

Start with clean profiles, then repeat with existing local state. Hold the
device, application workload and Tor availability constant. Record startup,
owned resources, generated credentials, disk writes, lookups and connection
attempts by subsystem. Separate shared Tor costs from each protocol.

| Enabled | Demonstrate | Reject |
| --- | --- | --- |
| Neither | Local lifecycle remains available | Any protocol initialization or traffic |
| Publishing only | Resolve a signed update and fetch a verified object | Tox login, discovery, files, keys or relay activity |
| Messaging only | Add a consenting test contact by Tox ID and exchange text | Mandatory IPNS lookup, content store, pins or IPFS discovery |
| Both | Run both cases, then disable or interrupt each in turn | Cross-protocol fallback, shared routing state or loss of the healthy session |

The [combined consumer](../journal/contact-hints.md) imports three
signed revisions in separate processes. Start without a public contact,
then advertise the existing peer and finally a different Tox identity.
Supply a valid routing key separately for the changed contact. Require
refusal before consent and a confirmed exchange on the original session.
On restart check the privately pinned first revision and followed current
revision separately. Check that publication still works and an established conversation
cannot silently change recipients. Test common Tor loss separately. Compare
separate and shared runtime configurations before adopting any sharing.
A simulated pass is insufficient for a claim about an existing public network.

## Public connectivity check

A small read-only check of a reputable service can precede M03b. Run this
manually on a disposable test machine. Provisioning uses ordinary HTTPS
and local DNS to download **public fixtures only** from
[CollecTor](https://collector.torproject.org/). This exposes the downloading
machine to CollecTor. Use a separate machine and copy the inputs if needed.
The client authenticates the consensus against the test build’s
[authority identities](https://gitlab.torproject.org/tpo/core/tor/-/raw/main/src/app/config/auth_dirs.inc)
and verifies microdescriptors by signed digest. It uses numeric guard
addresses and no application DNS. Relays can observe test traffic. Do not
use personal credentials or rely on this experiment for anonymity.

Run from the repository root with the provisioned compiler, curl, GNU tar
and xz. Keep the working directory private. Refresh expired snapshots with
`prepare`. The cache can be reused within the size limit.

```sh
set -e
python3 -B scripts/torcheck.py prepare
python3 agentic-pipelines/scripts/check_source_governance.py --repo-root .
export CGO_ENABLED=0 GOPROXY=off GOCACHE="$PWD/.agentic-pipelines/go-cache"
go test -c -tags torcheck -o .agentic-pipelines/tor-check/check ./myco/internal/channel
go -C tests test -c -tags torcheck -o ../.agentic-pipelines/tor-check/replay ./consumer
cd .agentic-pipelines/tor-check
python3 -B ../../scripts/offline.py "$PWD/check" -test.run '^TestPublicSnapshot$' -test.v
export MYCO_PUBLIC_CHECK=tor-project
./check -test.run '^TestPublicSeed$' -test.v -test.timeout 75s
python3 -B ../../scripts/offline.py "$PWD/replay" -test.run '^TestPublicDirectory$' -test.v
./check -test.run '^TestPublicCache$' -test.v -test.timeout 420s
./check -test.run '^TestPublicGuardPage$' -test.v -test.timeout 45s
./check -test.run '^TestPublicTor$' -test.v -test.timeout 100s
```

The [seed test](../journal/seed-verification.md) provisions a relay from
the authenticated reference fixture. Require two first-hop downloads from
that relay, then check signatures and reject rollback against the reference.
The external consumer reads `seed-roster` from the compiled pins and
`seed-response` from the successful download. Keep these files in a trusted
local working directory. Never source the roster from a relay. Run replay
only after the current seed test passes. With socket creation denied, use
the public API to initialize, restart, reject a changed key, roster or
consensus, and accept the untouched documents.

Fill missing descriptors serially in [bounded batches](https://spec.torproject.org/dir-spec/client-operation.html)
over Tor. Stop on incomplete authentication. Remove 128 non-primary records
from a memory copy and check that one library worker step restores their
exact bytes from the selected guard using one connection. Check one HEAD of the
[Tor Project website](https://onion.torproject.org/) at its pinned onion
identity. Accept HTTP 2xx or 3xx without following redirects or retaining
headers. Never serve as an exit or proxy, fall back directly, or let a peer
choose the destination. A separate fixed Wikipedia HTTPS check through an
existing third-party exit would test a different route. It would grant no
application permission to browse the public web.

For a Linux destination audit repeat the last command under `strace -f -qq`
with `-e trace=socket,connect,socketpair,listen,accept,accept4,bind,sendto,sendmsg,sendmmsg,io_uring_setup`.
Protect the raw trace locally. For the seed test expect two connections
to a single signed guard. For the onion site verify three TCP connections to one signed
Guard endpoint and no other traced network activity. Add
`-e inject=connect:error=ENETUNREACH` for the failure control. Expect a
failed test with exactly one attempted guard connection. Record only counts
and outcomes. The tagged test samples a guard per invocation. Avoid loops.

Keep bootstrap offline. Use cooperating test instances for exchanges and
isolated fixtures for faults, adverse inputs and load. A public response
alone cannot demonstrate the full destination audit, inbound NAT traversal,
IPFS or Tox interoperability, or independent operation under churn.

## Network boundary

Run `TestNET001ScheduledDirectory` and `TestNET003ScheduleInputs` under
the virtual clock. Require exactly two guard requests for a successful
scheduled refresh, one for the consensus and one for certificates. Wait
until signed freshness, clear disposable keys after use, and stop on
replacement, suspension or shutdown. Stall an acquisition with one
second left in the validity interval. It must end at expiry, with no
new attempt or cold startup. Keep an unchanged directory installed.
Run `TestNET001TimedRollover` while both service slots wait. Require
16 descriptor uploads per generation, new authenticated directory state,
advancing revisions and no leftover worker reservations.

Run `TestNET003FeedWrites`, `TestNET003DirectoryWrites`, `TestNET003BlockWrites`
and `TestNET001Microdescriptors` for [interrupted writes](../journal/write-failures.md).
Cut specific encrypted writes after setup, require failed operations at both
ends of a joined stream and verify that no lookup received a partial request.
A refused directory stream must leave the missing page eligible for retry.

Run `TestNET003PendingSource` and `TestNET003PendingColdSource` to check
[pending streams](../journal/pending-streams.md). Stall before a stream
exists. Cancel, replace, retire or expire the directory. Reject concurrent
or wrong-primary attempts and close any late connection. Confirm node
suspension interrupts a cold cache source still waiting for a stream.

For [suspension](../journal/participation.md), run `TestDSC003Suspend` and
`TestNET003SuspendRace`. Confirm session invalidation, refusal of forwarding,
cancellation, local withdrawals and concurrent shutdown. In the compiled
consumer check a pinned read, revocation while suspended and fresh provider
registration after resume. Repeat against actual transport workers when
available, including pending packet cancellation and route revalidation.

The [offline launcher](../scripts/offline.py) uses host libseccomp
and [Linux seccomp](https://man7.org/linux/man-pages/man2/seccomp.2.html).
Before the ordinary offline consumer runs, the [compiled inventory](../journal/offline-symbols.md)
checks `go tool nm` output for Go HTTP, dialer, resolver, listener and
socket function prefixes. Missing main or library entry points fail the
check. Inspect unexpected functions before changing the offline profile.
This check covers the unstripped consumer built by bootstrap. Dead code
elimination, inlining, direct system calls and other builds limit its
scope. Keep the independent runtime filter and destination audit.

After source governance, the [socket gate](../journal/socket-gate.md)
requires an ordinary pipe to succeed and socket and socketpair calls
to terminate their subprocesses with SIGSYS. The filter is loaded before
exec for Go test processes, the benchmark, race tests and external
consumer. Its child processes inherit the restriction. A missing library,
unsupported rule or failed control fails the run. Retry with a compatible
Linux build host. Do not relax the filter to qualify a failing feature.

The launcher denies socket creation, binding, listening, connection,
accept, message and datagram calls and io_uring setup. The build tools
and OS as a whole are outside this test. The filter alone cannot prevent
reads and writes on existing sockets. Before exec the launcher closes
descriptors above 2 and rejects socket-backed standard streams. Check
an explicitly passed extra descriptor disappears, simulate each standard
stream as a socket in isolation and keep the pipe control passing. This
test is independent of any live destination audit and adds no runtime
dependency to the library or consumer.

Run `TestNET003GuardProcess` for the [separate guard](../journal/guard-process.md).
Pass only anonymous pipes to the synthetic responder after filtering.
Check a confirmed rendezvous cookie agrees across processes, a guard
with another identity never sees circuit setup, early death fails link
authentication and death after reading the request cannot produce a
reservation. Bound and reap every child. Treat public test metadata as
fixture input and keep it separate from TLS. This exercises process
failure with a cooperating implementation. Independent interoperability
and observation on the wire remain open.

Run `TestNET003SeedErrors`, `TestNET003GuardRefusal` and, with
virtual time, `TestNET003GuardOpenClock`. Check absent, canceled and
partial seed results, a refused guard, a local descriptor shortage and
expiration during acquisition. Require a fixed error without endpoint
data. Distinguish the caller and seed timeouts from the primary's own
deadline. Exhaust the three sampled primaries, require no alternative
stream, and verify recovery at the first ten-minute boundary.

Run `TestNET001PinnedStart` and `TestNET003BootstrapCancellation` for
[pinned startup](../journal/cold-directory.md). Check first use and
returning nodes, malformed pins, missing streams, certificate conflicts,
rollback and an incorrect local key. Stall the first TLS handshake and
race another start, suspension, independent directory install and close.
Start both participants in the published peer test through this path.

Run `TestSEC001CertificateBundle` and `TestSEC001AuthorityRefresh` for
[pinned certificate retrieval](../journal/authority-refresh.md). Check
that unknown seats never enter the roster. Reject missing, duplicated,
truncated, oversized and corrupted records. Preserve the trusted
checkpoint when either request fails. A valid second response should
permit a newer signed directory without preloaded signing certificates.

Run `TestNET001GuardRefresh` for [signed guard refresh](../journal/guard-consensus.md).
Check the exact request, a signed reply over 20 KiB, the digest and stream
ID of each flow acknowledgment, invalid input, rollback, suspension during
receipt and rejection of retired work. Reopen and confirm the last valid
checkpoint still rejects the older signed directory.

Run `TestNET003ColdCache` and `TestDSC003PublishedPeers` for a
[cold cache](../journal/cold-descriptors.md). Give each node its own
seed keys outside the signed relay set. Inspect the complete sequence of
hashes at each seed and use the resulting independent caches for all
subsequent circuit creation. Test seed outage, no primary fallback and
suspension while a page is in flight.

Run `TestNET001Microdescriptors` and `TestDSC003PublishedPeers` for
[guard retrieval](../journal/guard-descriptors.md). Begin with only the
primary's microdescriptor in a signed 132-relay fixture. Check the exact
128-entry and three-entry requests, including flow acknowledgments after
50 and 100 data cells. Reject the second page with one byte of cache space
and verify that the first page and remaining budget stay intact. Reject corruption, omissions, duplicates, substitutions,
redirection and retirement. Use the completed cache for onion discovery.

Use `TestSEC001Certificate` to verify both signatures, fingerprint binding,
framing and rejection of structural fields. `TestNET001AuthenticatedRelays`
checks key rotation, missing seats, descriptor substitution, tampering and
signed malformed data. `TestRES001RelayBounds` checks relay count, ordering,
duplicate fields, endpoints and digest formats. The fixtures are synthetic.

Run `TestSEC001Consensus` with four synthetic authorities and a controlled
clock. Accept three valid votes and reject two even when a signer repeats
or another key expires. Try duplicate pins, altered bodies, corrupted
signatures, unknown signers, unsupported algorithms and malformed or
oversized framing. Test validity boundaries, refresh, rollback, conflicting
updates and reordering. Every failure must return an empty checkpoint.
`TestSEC001IndependentSignature` checks an OpenSSL-produced signature
with a separate single-key test roster. This tests byte compatibility only.
Neither fixture authenticates a real authority or supplies a relay list.

Run `TestNET001DescriptorBinding` and `TestSEC001DescriptorFields`.
Verify method-specific framing, signed key binding, expired state,
`NoEdConsensus` exclusion, digest substitution, repeated fields, malformed
families and oversized lines. Passing synthetic descriptors alone does
not qualify a relay or demonstrate a completed circuit.

`TestNET001Replicas` checks both sides of the noon rotation against independent
[placement calculations](../journal/descriptor-ring.md). Exercise signed updates, restart, interruption and rollback in the channel chain
fixture and [checkpoint tests](../journal/guard-checkpoint.md).
Run `TestSEC001ResolveIntroduction` for [introduction resolution](../journal/introduction-binding.md).
A correctly signed service descriptor with a substituted relay address,
key or unknown identity must release no offer. Require a matching signed
snapshot, eligible endpoint, current descriptor and increasing revision.

Run `TestNET001OnionRevisions`, `TestSEC001ConcurrentReservations`
and `TestNET003PreparationBoundary` for [durable counters](../journal/onion-revisions.md).
Run `TestSEC001InvalidRevisionState` for authenticated but inconsistent
version 2 records, including mismatched public keys and zero revisions.
Verify a canceled upgrade and canceled later write, address continuity,
revision advance after restart, day rollover, damaged state, invalid key,
overflow, missing state and concurrent writers. Confirm a missing signed
rotation or a suspended node cannot upgrade the identity.

Run `TestNET003ServiceKey` and `TestNET003ServiceEpoch` to check the
[renewal worker](../journal/renewal.md). Pause credential access, refuse
a duplicate start and cancel on suspension or directory replacement.
On the pinned toolchain run `TestNET001ScheduledRenewal` with virtual time.
Inspect two complete dispatches, refusal to unlock again and a source
failure both before the first attempt and after the first upload.
A partial batch must keep both slots available until cancellation.

Run `TestNET001DocumentRollover` and `TestNET003DocumentSource` for
[replacement](../journal/service-rollover.md). Refresh with the same
signed input while a guard acquisition is pending and check it stays
alive. Install the successor and check the old acquisition is canceled.
Count sixteen uploads per generation. Verify each signed period,
strictly increasing revisions for repeated periods and eight identical
replica bodies. Omit a non-guard descriptor, cancel or suspend and
immediately resume. None may authorize a second unlock.

Run `TestNET001ServiceWorker`, `TestNET003WorkerCleanup` and
`TestNET003IntroductionSeparation` for [automatic publication](../journal/service-worker.md).
Let the fixture identify each terminal from the actual extension.
Refuse missing credentials, incomplete descriptors and related candidates.
Cancel before upload, pause and resume dispatch, return one 503, then
check both sets of eight destinations plus one retry of the rejected
destination. Check failed registration, build, signing and closure.

Run `TestNET001ServiceRestart` in the parent package to check
[publication across restart](../journal/service-restart.md). Inspect the
actual bytes delivered to the synthetic directories and verify signatures,
unchanged identity, strictly increasing revisions and replica consistency.
Check the consumer dependency list for absence of `testdata/torlab`.
These in-memory responders are project test fixtures. Obtain independent
Tor interoperability evidence separately.

Run `TestNET001BothPeriods` and `TestNET003PublicationBounds` to check
[two-period publication](../journal/descriptor-publication.md). Compare
all POST bodies with their signed descriptors, reject one request at
the terminal, require a single retry and withhold renewal until every
placement succeeds. Exercise cancellation, time and attempt ceilings,
missing directory data, duplicate introductions and retired links.

Run `TestNET003LinkOwner` and `TestNET003LinkExpiry` for
[circuit ownership](../journal/circuit-owner.md). Stall the first
handshake, change the signed snapshot, and check the stale result.
Saturate all 16 links, reject the next one before writing, release
a slot and retire an established link. Check expiry and a late timer.
Run `TestNET001Checkpoint` separately through the public API.

Run `TestNET001MiddleWeights` for [weighted selection](../journal/middle-selection.md).
Check deterministic draws, duplicate and missing weights, entropy failure,
an invalid middle and recovery without changing the selected endpoint.

Run `TestNET001PrimarySchedule` and `TestNET001PrimaryRetry` for
[guard retry boundaries](../journal/guard-retry.md), reordered identities,
cancellation, invalid paths and first hop recovery despite a failed extension.
Use `TestNET001GuardWeights` and `TestRES001SampleLimits` for the first
draw. Check every ticket in a small unequal-weight fixture, missing
randomness, duplicate fields, zero capacity, expiry and loss of eligibility
after refresh. A successful sample is insufficient for a connection.

For the offline M03a slice, compare all three Tor address examples. Test
creation, duplicate refusal, restart, corrupted storage, cancellation and
substitution between publishing and onion records. Run the compiled
consumer under a socket-denying OS policy and verify a socket control fails.

Run `TestNET001InMemoryTLS`, `TestSEC001Chain`, `TestRES001HandshakeBounds`
and `TestNET003Cancellation`. Compare every client byte after negotiation,
swap TLS leaves, corrupt and expire certificates, mark unknown extensions
critical and stop the stream mid-handshake. Confirm no released stream
on failure. Repeat under the race detector. This exercises an in-memory
client and has no real-relay or network privacy result.

Compare `TestSEC001FirstHop` with independently calculated ntor-v3
request and key bytes. Reject mutated replies, replayed state and an
authenticated malformed extension count. `TestNET001CreateTLS` and
`TestNET003CreateFraming` check the dedicated TLS exchange, wrong
circuit IDs, cancellation and closure. These fixtures omit extension
negotiation and peer implementation trials.

Exercise `TestNET001StablePath` and `TestNET001ThreeHops`. Provide a
synthetic pinned chain, signed flags, protocol versions, distinct families
and a live validity interval. Inspect the two outgoing extension envelopes
and validate the resulting three layers over a memory stream. Change the
last padding byte, proof, direction and key. Interrupt a stalled extension.
Repeat under race instrumentation and keep external interoperation separate.

Use `TestNET001Control` and `TestNET003ControlBounds` to examine both
roles on isolated circuits. Independently check the introduction signature
and nonce binding and compare the reserved cookie. Try malformed extension
lengths, an unrelated acknowledgement, cancellation and role reuse.

Use `TestSEC001TorHSVector` to compare the encrypted introduction,
authentication result and seed from [Tor's published vectors](https://tpo.pages.torproject.net/core/torspec/rend-spec/text-vectors.html).
`TestSEC002Meeting` and `TestRES001MeetingLimits` check independent
ephemeral keys, ciphertext mutation, address substitution, wrong period,
one-shot completion, replay and saturation.

Run `TestNET001MeetingPair`, `TestNET003MeetingInterruptions` and
`TestSEC002InvalidRoles`. Check four dedicated circuits, cookie matching,
opposite virtual cipher and digest directions and rejection of a tampered
service proof. Interrupt each role and reject malformed acknowledgements.

Run `TestWEB002IsolatedStream`, `TestNET002NoProxy`,
`TestNET002NoDestination` and `TestNET003ReaderCancel`. Transfer a
multi-cell feed and style over joined in-memory endpoints. Verify local
withdrawal, no proxy request dispatch, rejection of addresses and flags,
and bounded interruption. Repeat with socket calls blocked by the OS.

Use `TestSEC001Period` to compare the blinded key and subcredential
to an independent fixture. Verify the type 8 certificate using the
standard library and reject period, expiry, identity and signature
substitution. Check minimum Go, module integrity and the CGO-free
consumer import graph when changing arithmetic dependencies.

Use `TestNET001Descriptor` and `TestSEC001Layer` to compare independently
encrypted bytes, change each fixture byte and check wrong periods, signing
credentials, relay substitution, maximum revision, unsupported formatting,
stale revisions and expired records. Require the verified offer in the
meeting and XML tests after a [two-circuit directory transfer](../journal/descriptor-transfer.md).
Run `TestSEC001Target` for [signed replica binding](../journal/replica-binding.md)
and reject identity, role, endpoint, key and clock substitution.
Run `TestNET002DirectoryLimits` for denial, truncation, interruption,
redirects, incorrect stream, replay and cell bounds. Repeat under syscall denial.

[Isolated route policy](../journal/route-scope.md) checks signed terminal
flags, both protocol ports, address classification, circuit role, peer
key, cancellation, failed onion pinning and retry exhaustion.

[Third-party stream fixtures](../journal/client-streams.md) use signed
synthetic paths. Observe the exact resolution and stream requests.
Change the reply address, refuse a port, omit confirmation data and
exercise both protocol clients independently with network access denied.

The [negotiation trial](../journal/stream-negotiation.md) checks exact
length prefixes, a separately packed Yamux header and protocol selection.
Reject other stream IDs, repeated SYN, invalid frames, missing agreement
and unbounded control traffic before accepting any application result.

For any transport candidate audit the actual library, build variants and
runtime options. Reject any local exit capability, even disabled. In an
isolated test network, submit remote forwarding requests for controlled
external destinations. Require zero attempted outbound connections on
their behalf, including retries, DNS and tunnel requests. Include a positive
local service request to distinguish rejection from a dead listener. Repeat
with client use of third-party exits allowed and disabled.

Use an isolated test environment with outbound traffic denied by default.
Record attempted destinations at the OS boundary as well as at the application
transport. Record DNS separately. Inventory allowed Tor bootstrap and relay
activity for the exact build. Check transport configuration and circuit roles
inside the implementation too. Socket traces alone cannot distinguish an exit
circuit inside Tor from an onion connection.

Run startup, discovery, feed ingestion, object fetch, redirects, messaging,
calls, retry and shutdown. Supply valid onion peers, arbitrary hostnames, IP
literals, unsupported address forms, malicious feed links and alternate peer
hints. Verify an onion route wins when both routes are available. Pin an
onion identity and fail its connection. Verify no silent substitution.
In isolated fixtures allow a local protocol client to reach a conventional
IPFS TCP peer and a Tox TCP relay through a simulated Tor exit. Check
bootstrap, protocol authentication, name resolution through Tor, blocked
ports and unsupported UDP or QUIC. Reject attempts by remote peers to
trigger external dialing. Verify no mode enables exit service, general
proxying or direct connections. Record real interoperability separately
for each protocol, including the circuit role and completed transactions.
Test unavailable Tor
before open, mid-transfer and after a network change. Count attempted
connections even if the sandbox refused them. Reject unexplained attempts.
Review exposed APIs, listeners, default transports and build options for
proxying or bypasses. Confirm verified local reads during the outage.

After controlled tests, introduce two consenting test nodes behind separate
NATs with no manual inbound rule. Verify both identities, exchange synthetic
data, suspend a device and reconnect. Repeat with stale and empty introductions.
Use owned or consenting peers for these exchanges. Keep load testing in
isolation. Report observed configurations and limits of the guarantee.

The [onion routing trial](../journal/onion-routing.md) sends IPNS and
provider requests on separate authenticated circuits after publisher
shutdown. Test a damaged signed answer, invalid query shapes, provider
withdrawal and byte equality of the independently held XML.

Use `TestDSC002ScheduledRouting`, `TestNET002RoutingApproval`,
`TestNET003RoutingEpoch` and the routing-only rejection in
`TestSTO002PublishedBlock` for [scheduled queries](../journal/scheduled-routing.md).
Close the independent signer after seeding the cache. Resolve the exact
signed name on one meeting and its root's providers on a second, with
one local maintenance tick between them. Require six client streams,
twenty-one host streams, no imported blocks or installed routes and
no implicit retry. Reject mismatched, expired, concurrent and retired
steps. A native router must refuse block protocol negotiation.

## Introduction tests

Use `TestID002PeerRestart`, `TestSEC001PeerProof` and `TestDSC001PeerTLS`
for [device authentication](../journal/peer-authentication.md). Check the
wrong installation, altered extension, invalid self-signature, missing
client certificate, expiration and interruption on a socket-free stream.

Run `TestNET002MalformedRequestCells` and `TestNET003PeerReplyInterrupted`
for the [reader failure cases](../journal/reader-failures.md). Malformed
stream IDs, empty DATA, oversize and excess fragments must not reach
the lookup. A truncated reply must never release partial bytes. Check
`TestWEB002ApprovedOnly` for independent service selection before and
after grant withdrawal and `TestNET003InactivePreflight` for loss of
directory state on suspension.

Run `TestNET003IdleDeadline`, `TestNET003DocumentWorker` and
`TestDSC003PublishedPeers` for the [document worker](../journal/document-worker.md).
Distinguish idle introduction deadlines from active control deadlines.
Verify two initial preparations, no extra stream after a rejected message,
one replacement on a local tick and joined shutdown. Read the canonical
peer list through the active period while the other waits.

Run `TestNET002ServiceMatch` and `TestNET003GuardPreparation` for
[service matching](../journal/service-match.md). Observe the preauthenticated
guard. Even one extension byte fails the negative test. Substitute an
unknown relay, changed address or key, another introduction or a relay
lacking HSRend. Reject bad MACs, replay and cancellation. Confirm a
failed first hop retains the primary retry delay.

Run `TestSEC001Contact`, `TestNET003InterruptedMeeting`,
`TestNET003RendezvousSeparation` and `TestNET003DiscoveryShutdown`
for [client selection](../journal/onion-client.md). Require three guard
streams for a successful request. Verify descriptor rollback and
substitution rejection, refusal of related relays, cancellation, a busy
reader, missing streams, rejected delivery and retirement. No alternate
route or residual rendezvous circuit may survive a failed attempt.

Run `TestDSC003PublishedPeers` and `TestNET002PeerFeedBoundary` for the
[isolated peer exchange](../journal/published-peers.md). In the
[scheduled trial](../journal/scheduled-peers.md) start the host with only
its disposable credential source, directory cache and primary stream source.
Count two registrations, sixteen uploads and two prepared guards. Capture
eight distinct current replicas from the observed terminals. Fetch the actual
posted descriptor at a selected replica. Check foreign ownership, wrong
service identity, invalid period slot, late listing changes, suspension
and absence of automatic republication. Reject XSLT, missing and
oversized responses and circuit reuse.

Run `TestDSC003PublicHints`, `TestNET002PeerDenial` and the isolated stream
fixture for the [offline RSS profile](../journal/peer-feed.md). Verify empty,
full and withdrawn lists in addition to malformed inputs and shutdown.

Run a client with a bundled contact, a manual invitation, retained peers and
no contacts, each in isolation. Test IPFS-only and Tox-only introductions,
both protocols together and a node without inbound reachability. Confirm
ordinary reachable hosts publish bounded RSS at `/peers` without opt-in.
Check namespace, version, identity fields and expiry. Block HTTP after initial
contact and verify native discovery still works. Check that a visitor cannot
enumerate accounts or recover live routing, contact or subscription tables.
Withdraw an advertisement and verify that it leaves the published list.

With no feeds approved for sharing, verify automatic introductions and
supported forwarding still work while connected. Attempt unauthorized
content requests and arbitrary relaying. Exhaust budgets and observe bounded
work. Suspend, resume, disconnect Tor and close the node. Check listener
and worker cleanup, retained pins and identities, and no background service.
Repeat with a headless node.

Feed the client duplicate, expired, malformed, oversized and unsupported
records, conventional IP and DNS referrals, a wrong peer key and a silent
endpoint. Check rejection or bounded failure at the correct step. Observe
connection attempts, including blocked ones. A healthy alternative should
still work. Record exposure if both protocols share one published host.

## Critical mass trials

Run `TestNET003DirectoryLookup` and the external withdrawal scenario
to check [lookup lifetime](../journal/directory-lookups.md). Refresh
the identical consensus, replace it, suspend, close and reopen. A late
response from work started before suspension must remain invalid even
after a successful refresh of the same consensus.

The [IPFS withdrawal simulation](../journal/iterative-routing.md) removes
a starter, creates a new signed revision and shuts down its publisher.
The compiled consumer exercises a returning reader and a fresh one
through an independently supplied replacement. The single-host
simulation does not satisfy the independent trial below.

Run TestDSC004ToxWithdrawal as an offline control. Compare the
[replacement relay trial](../journal/tox-withdrawal.md) with a restart
that loses the peer routing key. Provisioning a fresh key counts only
as a positive control. Require discovery without that assistance for a
successful fresh join.

Run `TestDSC004ScheduledWithdrawal` with a new maximum-length text for
each attempt. Require an acknowledged starter exchange, close its store,
verify the published replacement listing against an independent pin and
close the listing host. Reverse sender and receiver through the replacement.
Lock and reload the original sender, reject a missing key before opening a
session and a stale one during registration. Require both sides to report
failure without delivery. Repeat with the current key from an authenticated
Tox response. Run `TestINT002AnnouncedRoute` for both layers, exact sender,
changed tags, wrong keys, truncation, excessive referrals, expiry, replay
and permission changes. Run `TestINT002ReturnKey` for registration, a fresh ephemeral lookup
through two pinned nodes, conflicting reports, malformed packets and
consent withdrawal. Run `TestNET003ReturnKey` to stall one request
through deadline, suspension, lock or shutdown. The fixture implements
the final nodes and builds the DHT key response. It cannot establish
independent cold discovery. Keep all four relay attempts and the listing on scheduled isolated
services. No IPFS identities are needed.

Define critical mass operationally for **each** DHT. Before testing record
the versions and transport profile, observation interval, repetitions, target
join and lookup success rates, maximum tail latency and recovery time,
churn schedule and per-device resource limits. Include failure counts and
denominators. A threshold is meaningful only for that tested workload.

1. Start with three independently operated onion-only nodes and
   two fresh clients. Small ARM boards are a useful hardware target. Record
   common power, connectivity and operator dependencies. First demonstrate
   protocol compatibility between two nodes in isolation.
2. Run publishing alone, messaging alone and then both. From empty state
   join with a known contact and discover another peer via the selected
   protocol. Require actual DHT queries and useful returned routes. A
   hand-configured connection or relay-only chat cannot prove DHT operation.
3. Publish, resolve and retrieve verified data from a second provider.
   Independently establish a Tox friendship, exchange text in both directions
   and reconnect. Measure each protocol even if the other fails.
4. Remove one starter. Join a new device through a surviving introduction.
   Verify later arrivals automatically help as replacement peers. Withdraw **all**
   original starters, clear their addresses and let stale records expire.
   Keep enough willing providers and relays for the declared workload.
5. Restart a returning client using only retained nonstarter contacts.
   Introduce a clean client with a fresh invitation to a replacement peer.
   Repeat native discovery, **new** publication and lookup, new contact and
   message exchange. Partition and heal the network, rotate peers and
   repeat under increasing churn. Verify no dependence on a single original
   operator. Record any dependence on a replacement operator.
6. As negative controls, isolate a new client with no introductions and
   remove every willing provider for a selected object. Expect bounded,
   distinguishable failures. Throughout, check application destinations,
   Tor circuit roles and resource ceilings. Any exit or direct fallback fails.

Report the smallest **tested** passing configuration and any failing neighbors.
Separate simulation, controlled deployments and verified public interoperation.
Three hosts are an experiment size, never a guarantee. Repeat at different
scales before claiming resilience. Keep stress and fault tests off public peers.

### First controlled trial

This proposed baseline makes the first DSC-004 experiment repeatable.
It sets no universal threshold for network viability. Record changes
before collecting observations. Complete M03b before this field trial. The separate
public connectivity check can run earlier.

| Phase | Setup | Evidence required |
| --- | --- | --- |
| Isolation | On a private test network, exercise the shipping build with a separately implemented test peer. Run the destination audit above. | One approved service works. Interrupt Tor and retry. Local data remains available. No direct application connections, local DNS requests, local exits, proxying or remote-triggered Internet attempts. |
| Reachability | After M03b, put fresh clients D and E behind different NATs with no inbound mappings. Use disposable identities. | Each can authenticate the other, reject a substituted identity, reconnect after interruption and shut down cleanly. |
| Baseline | Start three independent onion nodes A, B and C. Join D and E with only one introduction each. Add independent replacements F and G through native discovery. | Record which node actually supplied each route. Publish new content and exchange private text both ways. Verify signatures, bytes and receipts. |
| Withdrawal | Remove A. After 10 minutes remove B and C. Eliminate their hints and allow stale records to expire. Keep F and G available. | D restarts without starter contacts. Reinitialize E in a separate clean directory with a fresh introduction to F or G. Require new lookups after a new revision and a changed contact routing key. |
| Recovery | Take F offline for five minutes, restore it, then repeat with G. Isolate a client for five minutes and restore connectivity. | Classify expected outages separately. Record time from restoration to the first successful new transaction. Repeat with both providers removed as a negative control. |

Use independent operators for A, B and C. Record shared dependencies
among replacements. Roles can reuse hardware between repetitions after
clearing disposable state. Obtain consent and private lab configuration
outside Git. No operator credentials, addresses, contact graphs, packet
bodies or private keys belong in the result. The trials use onion-only
routes. A third-party exit also invalidates a withdrawal result.

Run IPFS alone, Tox alone and both together. Repeat each profile three
times from clean state. In each repetition attempt ten fresh and ten
returning transactions per active protocol after starter withdrawal.
Spread attempts over at least 30 minutes. Supply a fresh app data root
for every fresh join. Require evidence of a native query and a useful
response from a surviving peer. A known content hash alone, a cached
answer or manually supplied peer routing key cannot pass.

For each protocol and profile, report successes out of 30 for each join
class. The provisional target is at least 29/30 in each, nearest-rank
p95 at most 60 seconds including failures charged 120 seconds, a hard
120 second transaction limit and recovery within five minutes of each
restoration. Shorter library timeouts still apply. Measure from local
request to verified content or authenticated receipt. Report every
failed attempt, including timeouts and wrong results. Any privacy,
integrity or authorization violation fails the run immediately. Record
unattempted cases as such. Do not convert a missing trial into zero
observed failures.

For each build record commit, toolchain, OS, architecture, transport
versions, configured storage and peer limits, peak and idle resident
memory, CPU, bytes, retries and shutdown time. Use the 20 MB executable
and 64 MB settled memory targets, the default store allocation and the
implemented per-operation limits. Report misses separately from violated
caps. Preserve only aggregate timings, counts and failure categories in
the public journal. Keep the per-role result separate from any claim
about the public network.

## Browser and feed tests

Run `TestREP003ScheduledHandoff`, `TestWEB004ProfileInputs`,
`TestWEB004WithdrawnProfile` and `TestNET002ProfilePath` for
[scheduled XML](../journal/scheduled-profile.md). Use an empty viewer
and an independently supplied signed record. Require exact XML types,
RSS and style from the last replica on distinct meetings. Reject control
characters, substituted payloads, HTML, invalid trust inputs and a grant
withdrawn after posting. Check the local viewer store remains empty.
These checks exercise a native reader. Run browser trials separately.

Run `TestWEB002` and the compiled `replicas.go` scenario first. Transfer
approved signed bytes via [terminal routing](../journal/provider-routing.md) through four installations and close each
source before reading the new copy. Compare identical RSS and style bytes,
assert loss of access on withdrawal and reject noncanonical paths. Repeat
with independently discovered onion sources when available.

* Run `TestWEB002DocumentRequests` and `TestNET002NoProxy`. Check the
  8 KiB edge, a split request, mixed-case headers, repeated framing
  fields, invalid targets and extra bytes. Reject before local lookup.
  Compare `go -C tests list -deps ./consumer` with CGO disabled across
  builds and check that serving XML does not pull in `net/http`.
* Request both profile URLs, the stylesheet and `/peers` with multiple
  user agents and Accept headers. Compare RSS bytes at both profile paths.
  Verify XML types, relative stylesheet resolution and no HTML responses,
  including errors, missing pages, HTML paths, raw CID and media requests.
  Require empty error bodies and no directory listings.
* Test Tor Browser and record version and settings. In an XSLT-capable
  reader check local HTML rendering, keyboard navigation, project details,
  the invitation, customization and the external GitHub warning. Observe
  only the feed and local stylesheet requests before explicit navigation.
  Check generated artifacts for external entities, stylesheet imports and
  untrusted markup. Change the root between requests and verify the old
  feed still resolves its matching stylesheet.
* Repeat without XSLT. Record raw XML, download or other browser behavior.
  Confirm a plain RSS reader and native Myco show the same item IDs, text,
  links and enclosure references. Neither should need the stylesheet.
  Keep the invitation out of items and native views.
* Navigate a public link, a missing target and a private target. Verify no
  accidental disclosure of private contacts, other accounts or subscriptions.
  Enable, change and withdraw a Tox ID and verify contact confirmation and
  the continued readability of previously distributed public copies.
* With disposable public and private fixtures, try unknown CIDs, an unrelated
  local pin, unsafe paths, active markup, external assets, writes and oversized
  requests. Observe the absence of external retrieval, private data leaks,
  executable uploads and state changes. Repeat after disabling serving.
* Move between two hosts serving the same root, stop the publisher and
  expire its record. Compare content IDs, provenance and archive labels.
  Independently verify the native result. In isolation, test an IPFS reader
  with and without a reachable copy. Count no public swarm announcements
  without authorization. Do not expose real user content to test cross-publication.

## Objects and feeds

Run `TestSTO002PublishedBlock`, `TestNET002BlockApproval` and
`TestNET002BlockPort` for [scheduled transfer](../journal/published-block.md).
Start both nodes from separate protected identities and directory caches.
Use the posted descriptor and a locally selected feed CID. Check the bytes
after import. Withdraw after posting and substitute each device separately.
Each denial must leave the block absent. Reject the disabled port, a nonempty
address, a different stream ID and any missing service pin. Wrong credentials,
expired routes and invalid targets must not open a guard connection.

Run `TestSTO002Frames`, `TestSEC002BlockGrants`, `TestSTO002IsolatedBlock`
and `TestNET002BlockBoundary`. Exercise [mutual TLS inside the onion stream](../journal/authenticated-block.md)
with synthetic device credentials. Verify a wrong device cannot reach
the lookup and use `TestRES001StreamBounds` to check both directions. Check [one-block framing](../journal/block-stream.md),
denied independent storage, truncated cells, incorrect digests, replay,
role and destination rejection, shutdown and a clean retry. A successful
block import cannot authorize serving the feed.

For `PutBlock`, `ImportBlock` and `Block` run the `TestSTO001` cases and
`tests/consumer/blocks.go`. Compare independent empty and nonempty CID
vectors. Verify no implicit identity, duplicate record, write on mismatch,
corrupt read, permissive path parsing or mutable alias survives restart.
Check maximum size, cancellation, concurrent import and symlink refusal.

Run `TestINT001`, `TestPUB`, `TestWEB` and the external publication scenario.
Compare the independently signed record byte for byte, then test wrong names,
malformed fields, signed invalid XML, unsafe links, duplicate IDs, escaped
size limits, cancellation and corruption of each leaf, root and pointer.
Rebuild the two-link directory with an independent encoder and transform the
RSS with a local XSLT processor. Check escaped text and navigation. Keep
browser, live lookup and transport evidence separate.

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

Run `TestREP001FollowApproval` and `TestREP003ScheduledReplica` for the
[isolated follower](../journal/follow-replica.md). Stop the original author,
approve a specific replica, then retrieve both root and leaf and compare
the signed bytes, verified RSS and retention status. Repeat with the same
record and no new guard requests. While waiting for the second request,
compete for the same slot, unfollow, lock, suspend, replace the directory
or revoke the replica grant. Check that interrupted transfers leave neither
block behind. This trial supplies the lookup result separately.

Run `TestDSC002Registration`, `TestNET002RegistrationPolicy` and
`TestNET003ListingInterruption` for [provider admission](../journal/authenticated-advertisements.md).
Use a freshly pinned sending device, then change the sender or publisher,
withdraw after connection setup and attempt to write to a read-only router.
Reject partial messages, altered signed bytes and a changed acknowledgment.
Cut the acknowledgment after acceptance to check uncertain delivery.

Use `TestREP003ScheduledHandoff` for the [scheduled handoff](../journal/scheduled-handoff.md).
Give each of three new subscribers a trusted name and a different routing
cache that received one authenticated advertisement. Let the subscriber
discover the device and onion, then approve them independently. Check the
complete publication over two more meetings. Stop each source before
creating the next reader. Prove the final holder can grant and withdraw
document access and keep reading offline. Explicitly fail the next
transport with an empty store. No external network is involved.

Run `TestREP001FollowCycle` and `TestNET003FollowLookup` for the
[combined follow operation](../journal/follow-cycle.md). Publish both
services, complete the name and provider exchange, then retire the routing
service as the block transfer begins. Count twelve client guard streams
and two local 15-second waits. Require verified bytes and a single wake.
Remove the claim during the first wait and expire the routing pin in a
separate run. Refuse a referral to a different router, a provider mismatch
and a guard outage without a content request. Confirm the job slot clears.

Run `TestREP003PartitionRecovery` with virtual time. Pin the original
revision and close the reader and starter. Publish and replicate an
update while the reader is absent. Close the publisher before returning.
Use a replacement directory of providers, interrupt the first transfer,
check no notification and recover through the verified replica. Confirm
one change signal. After another restart, reject a stale signed result
and reuse the current one without contacting either provider. Keep
both archives after expiry, reject expired network use and require a
new grant to share. Keep Tor authority pins separate from IPFS starters.

Run `TestDSC002ProviderLookup` and `TestRES001TerminalLimits`. Exercise
sender mismatch, byte mutation, address changes, expiration, conflicts,
withdrawal and overload. Verify the consumer still obtains the root and
feed after removing the initial routing cache.

Run `TestREP001`, `TestREP002`, `TestPRV002` and the external publication
scenario. Compare one byte short with exact capacity, then reopen below
current usage. Check claims across accounts, histories and locks. Verify
shared style reuse, grant withdrawal, restart and cleanup protection.
Logical quota failures do not cover physical disk exhaustion.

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
6. Pin a followed feed, restart and unpin. Verify tracking continues. Pin
   again and unfollow. Confirm the manual claim survives restart, no new
   updates are tracked and neither action grants serving permission.
7. Share one object across two feeds and a manual pin. Unfollow one, withdraw
   serving, reduce the budget and fill the disk during a new transfer. Verify
   independent claims, accounting, announced availability and recovery. Test
   retraction without promising erasure of copies held by others.

Vary population and simultaneous outages. Track lookup attempts, delay,
transfer volume, storage, stale results and progress of an unrelated reader
while one peer stalls. State the assumptions under which convergence is expected.

## Communication

Use `TestINT002Data`, `TestMSG002Delivery`, `TestSEC002Ordered` and
`TestMSG003Indicators` for [encrypted delivery](../journal/tox-messages.md).
Check acknowledgment loss, retry, duplicate display suppression, delayed
receipts, unconfirmed packets, nonce bounds and indicator expiry. Compare
the full encrypted packet against the independent fixture.

Use `TestINT002CookieVector`, `TestMSG001Handshake`, `TestMSG001BoundCookie`
and `TestSEC001SessionLimits` for [isolated peer authentication](../journal/tox-session.md).
Require independent packet bytes, matching ephemeral material and rejection
of altered, reflected, expired, replayed and revoked inputs.

Run `TestINT002ToxAddress`, `TestMSG001Consent` and `TestSEC001ChatState`
for [offline Tox policy](../journal/tox-contacts.md). Test a changed nospam
value, different public key, rejected self-contact, encrypted storage,
cancellation during activation or update and a block across restart.
The external Tox-only scenario must leave publisher and IPFS keys absent.

Use `TestMSG004PrivateFile`, `TestSEC002FileControl` and
`TestRES002FileCleanup` for the [private file profile](../journal/private-file.md).
Exercise zero, exact chunk, multiple chunks, quota, forged completion,
repeated final data and crossing cancellation with a pending chunk.

Run `TestMSG004PublishedRelay`, `TestMSG004RelayBounds`,
`TestMSG004RelayInterrupted` and `TestNET002RelayCounts` for
[one-chunk delivery](../journal/relay-file.md). Compare a full chunk with
the exact authorized offer. Change only the digest and require both sides
to observe refusal. Block during setup, cancel without a receipt while
the sender has reserved bytes, and verify cleanup. Reject unsafe labels,
oversize input, invalid voice data, premature decisions and false receipts.
Exhaust text and file allowances separately.

Run `TestMSG004RelayDecision` and the [external relay client](../tests/consumer/relay.go).
Change the original input after setup. Check that the displayed metadata
and delivered bytes still agree. Refuse a changed digest, an allowance
one byte short, input before the decision and a second reply. Exercise
local refusal, receipt damage, sender reservation failure, close and
failed wrapping. Only the receiver may see the verified file. Require
the sender to reject a damaged final receipt.

Run `TestAV001PublishedClips`, `TestMSG004RelayProgress`,
`TestMSG004RelayStop` and `TestNET002ExcessRelayBudget` for
[bounded recordings](../journal/relay-clips.md). Keep the original
49-cell and 15-second limits. Compare the maximum WAVE payload and
two YUV frames after verified delivery. Reject a fifteenth chunk, missing
progress and a duplicate. Interrupt after the first nonzero chunk and
inspect the cleared buffer and both node reservations. Exercise explicit
decoding and interrupted delivery through the compiled consumer too.

The [recording trial](../journal/media-clips.md) checks delayed access
to synthetic clips, format rejection and independent decoding.

The [four-member trial](../journal/private-group.md) uses separate stores,
removes a partitioned participant and requires fresh sessions for rejoin.

The [mail trial](../journal/private-mail.md) tests one-use authorization,
separate node lifetimes, withdrawal and receipt recovery after restart.
Run the compiled [private provisioning scenarios](../journal/private-provisioning.md).
Check that only the approved roster receives a fresh invitation from the
organizer. Require an authenticated pair for each invitation and grant,
fresh group sessions and a separate volunteer identity. After provisioning,
close the recipient before deposit, close the sender before pickup and
drop the first receipt. Check altered ciphertext and receipt rejection,
restart without duplicate display and verify the returned receipt against
the original packet after the sender returns.

Use `TestMSG002PublishedRelay`, `TestNET002RelayApproval` and
`TestNET003RelayShutdown` for the [published relay](../journal/published-relay.md).
Require two separate pinned clients, one message and one authenticated
receipt. Count guard accesses before accepting the first client. Reject
incorrect relay and participant pins, block the recipient during setup,
check that no IPFS identity appeared and stop startup at registration,
upload and second preparation. Let both idle slots time out. Repeat any
independent discovery trials separately.

The [paired relay trial](../journal/paired-relay.md) checks the client
handshake against independent bytes and injects interruptions during
registration, notification and forwarding.

The [onion chat trial](../journal/onion-chat.md) exercises full-length text
through two synthetic rendezvous paths. Deny an address-bearing stream,
wrong relay membership, wrong inner identity and modified envelope.
Interrupt the setup and writes. Check successful delivery separately.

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
  implementation under the same Tor policy. Record unavailable paths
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

Run `TestRES002DocumentLifetime` for the [isolated lifetime workload](../journal/service-lifetime.md).
After a warm cycle alternate retirement and cancellation across four
more cycles with two registrations, sixteen uploads and two idle
preparations each. Require four owned links while waiting, no extra
acquisitions on idle ticks, no retained links, timers or work reservations
after stopping and no increase in process descriptors or goroutines
after one second. Keep whole-test RSS and timing separate from the
external consumer and from future live measurements.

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
