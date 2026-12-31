# libmyco roadmap

**Owns** the order of work, status, dependencies, acceptance demonstrations
and open decisions. The first product goal is a verifiable publication that
outlives its original host. The first engineering task is a tiny external Go
consumer with a real failing test and a measured build.

## Capabilities

Read top to bottom for the proposed path. Dependencies govern implementation.
Within communications the progression is roughly easiest to hardest **after**
the shared foundations exist. Start cheap feasibility studies early. Completing
a study can establish a limit without delivering a feature.

| ID | Observable capability | Difficulty | Feasibility estimate | Precedent or evidence | Needs | State |
| --- | --- | --- | --- | --- | --- | --- |
| M00 | Navigate the design and run the development scaffold | Low | Demonstrated locally | [Bootstrap record](journal/bootstrap.md) and [document review](journal/founding-documents.md) | — | Baseline |
| M01 | Import, open and close a minimal Go node under test | Low | Favorable | [Engineering lineage](PRIOR_ART.md#design-lineage) | M00 | Next |
| M02 | Reopen a persistent local identity offline | Medium | Favorable | Apparat, Tox | M01 | Planned |
| M03a | Embed Tor and host a v3 onion service in pure Go | High | Prototype needed | [Gonion and Bine](PRIOR_ART.md#transport-and-content) | M01 | Planned |
| M03b | Enforce onion-only traffic through failures and retries | High | Unproven boundary | OpenBazaar's broader mode illustrates the gap | M03a | Planned |
| M04a | Authenticate introduced peers across NATs | Medium | Favorable | Onion services, Apparat | M02, M03b | Planned |
| M04b | Find reachable peers without a mandatory central directory | High | Open design | libp2p, Briar | M04a | Planned |
| M05a | Store and verify immutable content locally | Low | Favorable | Boxo | M01 | Planned |
| M05b | Exchange verified objects over onion services | Medium | Plausible | Boxo, OpenBazaar, OnionShare | M04a, M05a | Planned |
| M06a | Publish RSS with a stable signed IPNS pointer | Medium | Favorable for a defined profile | RSS, Boxo | M02, M05a | Planned |
| M06b | Resolve revisions and retain verifiable archives | Medium | Plausible | IPNS record rules | M05b, M06a | Planned |
| M07a | Follow by name and pin selected content automatically | Medium | Plausible | [Scuttlebutt](PRIOR_ART.md#replication-and-communication) | M06b | Planned |
| M07b | Control retention, bandwidth and redistribution independently | Medium | Plausible | IPFS pins, Apparat grants | M07a | Planned |
| M08a | Discover willing replicas while a publisher is offline | High | Open design | Partial parallels in Scuttlebutt and OpenBazaar | M04b, M07b | Planned |
| M08b | Sustain a publication through successive peer departures | High | Needs demonstration | No complete precedent assumed | M08a | Planned |
| M09a | Establish, approve and block a contact | Medium | Plausible | [Tox implementations and Briar](PRIOR_ART.md#replication-and-communication) | M04a | Planned |
| M09b | Exchange private one-to-one text | Medium | Plausible | Tox messaging | M09a | Planned |
| M10a | Opt into presence and typing indicators | Low | Favorable after messaging | Tox events | M09b | Conditional |
| M10b | Offer, accept and cancel a private file | Medium | Plausible | Tox transfers, OnionShare | M09b, M05b | Planned |
| M11a | Send recorded voice | Medium | Plausible | File transfer and audio codecs | M10b | Planned |
| M11b | Send recorded video | Medium | Plausible | File transfer and video codecs | M10b | Planned |
| M12a | Exchange private group text | High | Membership design open | Tox groups, Briar forums | M09b | Conditional |
| M12b | Deliver a message across non-overlapping sessions | High | Store and consent design open | toxcore-go extensions | M09b | Conditional |
| M13 | Build a forkable Myco client using only public calls | Medium | Favorable | Apparat shared operations | M08b, M09b | Planned |
| M14 | Hold a live voice conversation | Very high | Uncertain quality | OnionPhone, ToxAV | M09b, M11a | Research |
| M15 | Hold a live video call | Very high | Uncertain quality and load | ToxAV outside our full constraints | M14, M11b | Research |
| M16a | Support group voice | Very high | Uncertain | Group membership and voice studies | M12a, M14 | Research |
| M16b | Broadcast live audio | Very high | Scale unknown | Voice study only | M14 | Research |
| M16c | Broadcast live video | Extreme | May be impractical | No qualifying demonstration yet | M15, M16b | Research |
| M16d | Support group video conferencing | Extreme | May be impractical | No qualifying demonstration yet | M15, M16a | Research |
| M16e | Interoperate with unmodified public Tox clients | Unknown | May conflict with onion-only operation | Native Tox transport assumptions | M09b | Research |
| M17 | Qualify the stable library and documented profiles | High | Evidence required | Independent review and real devices | M13, all claimed features | Planned |

**Difficulty** estimates the work to implement and verify a capability.
Low means familiar local behavior, medium means integration across boundaries,
high means substantial original engineering, very high means experimental
performance work and extreme means possible fundamental constraints.
Unknown indicates a compatibility decision precedes estimation.
**Feasibility** is confidence under the combined constraints. A working
analogue elsewhere does not mean the row is implemented here.

**State** distinguishes a bounded baseline, the next unstarted task, planned
work, optional scope and open research. During execution use active, blocked,
verified, deferred or unsupported with a link to the relevant plan or decision
and its evidence. Record the environment for a verified claim. Keep a feature
open when only a narrower test passes. No library capability is implemented.

## Working sequence

Each group below gives a runnable checkpoint, a failure case and the
governing requirements. Subrows such as M03a are independently observable
steps toward that checkpoint. The **Needs** column lists direct prerequisites
for a demonstration. The working order prioritizes publishing even when a
messaging task could start earlier. Use the same
[engineering review](docs/ENGINEERING.md#demoscenization-review) and
[verification rules](docs/TESTING.md#evidence) throughout.

### First consumer

* M00 covers [DOC-001 and TST-001](docs/REQUIREMENTS.md#foundation). The
  eight documents and the working scaffold establish the starting point.
  Library tests and compilation are still skipped.
* M01 covers [ENG-001, API-001 and TST-002](docs/REQUIREMENTS.md#foundation).
  Select the module path, supported Go version, package layout and smallest
  external consumer. Reconcile Go's package location with the source-root
  policy before adding files. Document import and dependency choices.
* Begin [RES-001, RES-002 and RES-003](docs/REQUIREMENTS.md#resources) with
  the first node. Record an empty Go control and a local open/close baseline.
  Exercise cancellation and failed open. Carry these checks forward as each
  resource is introduced. Defer network measurements until a network exists.

**First handoff.** Link one M01 plan when work begins. Start with an external
consumer test that cannot pass on the scaffold. Demonstrate the failure, then
a pure-Go open, local operation and close. Connect actual test and compile
commands to Bootstrap. Prove that a failing test and a failing source gate
each block compilation. A Go library build alone need not emit an executable,
so measure an importing program. Keep networking out of this first slice.

### M02 through M04 — identity and reachability

* M02 covers [ID-001, ID-002, SEC-001 and PRV-001](docs/REQUIREMENTS.md#identity-and-privacy).
  Reopen an identity offline. Simulate damaged storage and wrong credentials.
  Resolve custody and loss semantics before preserving real user data.
* M03 covers [NET-001, NET-002 and NET-003](docs/REQUIREMENTS.md#network-and-discovery).
  Exercise M03a in isolation. M03b gates live use. Show a reachable service,
  then remove connectivity. Require the [network boundary checks](docs/TESTING.md#network-boundary)
  even on retries. A connection to the wrong destination fails the milestone.
* M04 covers [DSC-001](docs/REQUIREMENTS.md#network-and-discovery) and
  [SEC-002](docs/REQUIREMENTS.md#identity-and-privacy). Introduce two isolated
  peers, authenticate the expected identities, reject an unauthorized
  operation, lose connectivity and reconnect. Demonstrate an alternate
  introduction when the first peer disappears.

### M05 through M07 — publish and follow

* M05 covers [STO-001 and STO-002](docs/REQUIREMENTS.md#storage-and-publishing).
  Store an object offline and fetch it remotely. Interrupt the transfer, then
  retry with wrong bytes. Confirm that no incomplete object becomes readable.
* M06 covers [INT-001, PUB-001, PUB-002 and PUB-003](docs/REQUIREMENTS.md#storage-and-publishing).
  Publish two feed revisions with one enclosure. Check independent parsing,
  stale and conflicting records, archive access and expiry.
* M07 covers [REP-001 and REP-002](docs/REQUIREMENTS.md#replication) and
  [PRV-002](docs/REQUIREMENTS.md#identity-and-privacy). Follow, restart,
  serve by choice, fill an allowance, unfollow and release only the intended
  claims. Compare the view from a second peer before and after consent.

### The offline publication demonstration

M08 covers [DSC-002](docs/REQUIREMENTS.md#network-and-discovery) and
[REP-003](docs/REQUIREMENTS.md#replication). This is the central proof of
value. Capture the [complete handoff test](docs/TESTING.md#replication-and-discovery).

1. Alice publishes. Bob follows, retains and elects to serve.
2. Alice stops. A new Charlie knows the feed identity and how to join the
   network, with no provider address or cached object. Charlie discovers Bob
   and independently verifies Alice's work.
3. Charlie consents to serve. Bob stops. A fourth reader retrieves from Charlie.
4. Remove the last provider. Detect unavailability. Reintroduce a newer version
   after a partition and demonstrate safe reconciliation.

A manually supplied provider address is useful for M05. It fails M08.
If discovery requires an indispensable operator or unacceptable exposure of
subscriptions, record the constraint and revisit the design.

### M09 through M13 — communications and Myco

* M09 covers [INT-002, MSG-001 and MSG-002](docs/REQUIREMENTS.md#messaging-and-tox).
  Establish a contact, exchange confidential text, retry after an ambiguous
  disconnect and block the contact. Report the actual compatibility level.
* M10 covers [MSG-003 and MSG-004](docs/REQUIREMENTS.md#messaging-and-tox).
  Check indicator expiry independently of an accepted, rejected or cancelled file.
* M11 covers [AV-001 and AV-002](docs/REQUIREMENTS.md#recorded-and-live-media).
  Demonstrate delayed playback under a size limit and refusal of malformed media.
* M12 covers [MSG-005 and MSG-006](docs/REQUIREMENTS.md#messaging-and-tox).
  Test group removal and offline storage independently. Specify who holds
  ciphertext, how long and how actual receipt is distinguished from storage.
* M13 covers [API-002](docs/REQUIREMENTS.md#release). Publish, follow, read
  offline and message from a small terminal client. Reproduce the operations
  from an independent application. A private import or filesystem shortcut
  is an API finding. Consider desktop and mobile work after this check.

### M14 through M16 — experimental limits

Use [AV-003, AV-004, AV-005, AV-006, AV-007 and AV-008](docs/REQUIREMENTS.md#recorded-and-live-media)
for individual voice, video, group voice, audio broadcast, video broadcast
and conferencing respectively. Use [INT-003](docs/REQUIREMENTS.md#messaging-and-tox)
separately for public Tox peers.

Before expanding a prototype, set a minimum useful quality and a maximum cost
for the intended device and topology. Run the [media trials](docs/TESTING.md#live-media)
and report the range of conditions tested. Advance only the demonstrated
profile. If quality is inadequate, test a narrower explicit mode or defer.
If interoperability demands a forbidden route, mark that profile unsupported.
A failed research outcome cannot justify an exit or direct fallback.

### M17 — stable release

Apply [REL-001 and REL-002](docs/REQUIREMENTS.md#release) and
[release qualification](docs/TESTING.md#qualification). Publish the supported
API, migration and recovery procedure, limits, tested profiles, independent
review results and outstanding risks. Treat Linux, Windows, macOS and Android
and amd64, arm64 and smaller ARM systems as candidates. Select actual
combinations by evidence. A stable publishing and messaging release can ship
without successful live media or public Tox interoperability.

## Decisions to investigate early

| Before committing to | Compare or demonstrate | Decision if evidence is weak |
| --- | --- | --- |
| M01 distribution | [Licensing goals](PRIOR_ART.md#project-licensing), consumer import path, dependency and binary costs | Keep examples provisional and defer a stable distribution claim |
| M02 identity | [Ownership](docs/ARCHITECTURE.md#ownership), continuity after device loss, rotation and correlation risks | Restrict initial scope and describe recovery limits |
| M03 transport | [Pure-Go feasibility and destination isolation](docs/ARCHITECTURE.md#network-boundary) with an independent review plan | Record a blocker if either constraint fails |
| M04 and M08 discovery | [Introductions versus provider hints](docs/ARCHITECTURE.md#discovery), load, churn and disclosure | Label a known-peer demonstration narrowly |
| M06 and M07 defaults | [Feed representation](docs/ARCHITECTURE.md#publication-flow), expiry, [retention and serving choices](docs/ARCHITECTURE.md#retention-and-consent) on a small device | Keep defaults provisional until budget and consent trials pass |
| M09 and M16 compatibility | [Tox behavior, protocol and native peers](docs/ARCHITECTURE.md#private-communication) using independent observations | Report exact gaps and obtain a decision on any substitute |
| M14 and M15 design | [Timing constraints](docs/ARCHITECTURE.md#real-time-limits) using a small controlled media experiment | Keep recordings independent and avoid premature codec infrastructure |

## Closing a milestone

- [ ] Record the exact scope, prerequisites, decision owner and remaining uncertainty.
- [ ] Demonstrate a complete runnable outcome or a reproducible research decision.
- [ ] Exercise positive, negative, privacy, interruption and recovery cases as applicable.
- [ ] Record resource measurements, simplification decisions and regression results.
- [ ] Update the owner document, status, evidence links and limitations together.
      Archive only completed plan scope. Keep unresolved claims visible.
