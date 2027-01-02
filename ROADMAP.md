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

`[ ]` Not started · `[?]` In progress or partial · `[x]` Complete

| ID | Observable capability | Difficulty | Feasibility estimate | Precedent or evidence | Needs | State |
| --- | --- | --- | --- | --- | --- | --- |
| M00 | `[x]` Navigate the design and run the development scaffold | Low | Demonstrated locally | [Bootstrap record](journal/bootstrap.md) and [document review](journal/founding-documents.md) | — | Baseline |
| M01 | `[x]` Import, open and close a minimal Go node under test | Low | Favorable | [Engineering lineage](PRIOR_ART.md#design-lineage) | M00 | [Verified on Linux amd64](journal/first-consumer.md) |
| M02 | `[x]` Generate, load and recover credentials offline through the public API | Medium | Favorable | Apparat, Tox | M01 | [Verified offline on Linux amd64](journal/offline-credentials.md) |
| M03a | `[?]` Embed Tor and host a v3 onion service in pure Go | High | Hosting unproven | [Tor feasibility](PRIOR_ART.md#embedded-tor-feasibility) | M01 | Partial · [Directory](journal/descriptor-keys.md) · [Isolated circuit](journal/three-hop.md) · [Restricted stream](journal/onion-reader.md) · [Service descriptor](journal/service-descriptor.md) · [Guard persistence](journal/guard-checkpoint.md) · [Retries](journal/guard-retry.md) · [Opening failures](journal/guard-open.md) · [Middle selection](journal/middle-selection.md) · [Circuit ownership](journal/circuit-owner.md) · [Placement](journal/descriptor-ring.md) · [Transfer](journal/descriptor-transfer.md) · [Replica binding](journal/replica-binding.md) · [Introduction lookup](journal/introduction-binding.md) · [Two-period publication](journal/descriptor-publication.md) · [Durable revisions](journal/onion-revisions.md) · [Service restart](journal/service-restart.md) · [Service worker](journal/service-worker.md) · [Scheduled renewal](journal/renewal.md) · [Directory rollover](journal/service-rollover.md) · [Onion client](journal/onion-client.md) · [Service rendezvous](journal/service-match.md) · [Guard descriptors](journal/guard-descriptors.md) · [Guard refresh](journal/guard-consensus.md) · [Signed freshness timer](journal/scheduled-directory.md) · [Pinned certificates](journal/authority-refresh.md) · [Pinned startup](journal/cold-directory.md) · [Cold cache](journal/cold-descriptors.md) · [Public HTTP 200](journal/public-onion.md) · [Live guard page](journal/directory-pages.md) · [Provisioned seed](journal/seed-verification.md) |
| M03b | `[?]` Enforce Tor transport, onion preference and exit restrictions through failures and retries | High | Unproven boundary | OpenBazaar's broader mode illustrates the gap | M03a | [Socket gate](journal/socket-gate.md) · [Compiled inventory](journal/offline-symbols.md) · [Route policy](journal/route-scope.md) · [Pending streams](journal/pending-streams.md) · [Broken writes](journal/write-failures.md) · [Guard process](journal/guard-process.md) · [Isolated clients](journal/client-streams.md) · [Guard trace](journal/public-onion.md) · deployment audit pending |
| M04a | `[?]` Authenticate introduced peers across NATs | Medium | Favorable | Onion services, Apparat | M02, M03b | [Device credentials](journal/peer-authentication.md) · [Isolated IPFS authentication](journal/authenticated-block.md) · [Tox paths](journal/onion-chat.md) · NAT pending |
| M04b | `[?]` Find reachable peers without a mandatory central directory | High | Open design | libp2p, Briar | M04a | [Hint parsing](journal/peer-feed.md) · reachability pending |
| M04c | `[?]` Automatic introductions and bounded forwarding, including read-only `/peers` | Medium | Controlled trial needed | Independent native bootstrap paths | M04b | [RSS introductions](journal/peer-feed.md) · [Published peer exchange](journal/published-peers.md) · [Scheduled exchange](journal/scheduled-peers.md) · [Document worker](journal/document-worker.md) · [Paired relay](journal/paired-relay.md) · [Isolated forwarding](journal/onion-chat.md) · [Suspension](journal/participation.md) |
| M05a | `[x]` Store and verify immutable content locally | Low | Verified for raw CIDv1 | Boxo | M01 | [Offline blocks](journal/local-blocks.md) |
| M05b | `[?]` Exchange verified objects over onion services | Medium | Plausible | Boxo, OpenBazaar, OnionShare | M04a, M05a | [Block transfer](journal/block-stream.md) · [Mutual TLS](journal/authenticated-block.md) · [Stream negotiation](journal/stream-negotiation.md) · [Published block](journal/published-block.md) · live trial pending |
| M06a | `[x]` Publish RSS with a stable signed IPNS pointer | Medium | Favorable for a defined profile | RSS, Boxo | M02, M05a | [Local v2 profile](journal/signed-feeds.md) |
| M06b | `[?]` Resolve revisions and retain verifiable archives | Medium | Plausible | IPNS record rules | M05b, M06a | [Offline import and archives](journal/signed-feeds.md) · [Scheduled resolution](journal/scheduled-routing.md) · live lookup pending |
| M06c | `[x]` Generate a public profile, browser invitation and RSS from one root | Medium | Favorable | RSS and XSLT | M06a | [Generated RSS and local transform](journal/signed-feeds.md) |
| M07a | `[?]` Follow by name and pin selected content automatically | Medium | Plausible | [Scuttlebutt](PRIOR_ART.md#replication-and-communication) | M06b | [Offline claims](journal/offline-retention.md) · [Replica update](journal/follow-replica.md) · [Lookup through commit](journal/follow-cycle.md) · live updates pending |
| M07b | `[?]` Control retention, bandwidth and redistribution independently | Medium | Plausible | IPFS pins, Apparat grants | M07a | [Quota and consent](journal/offline-retention.md) · [Service denials](journal/reader-failures.md) · traffic trials pending |
| M07c | `[?]` Browse approved local profiles through a read-only onion host | Medium | Requires isolation checks | OnionShare and IPFS gateway conventions | M03b, M06c, M07b | [Isolated XML stream](journal/onion-reader.md) · [Request limits and footprint](journal/reader-footprint.md) · live verification pending |
| M08a | `[?]` Discover willing replicas while a publisher is offline | High | Open design | Partial parallels in Scuttlebutt and OpenBazaar | M04b, M07b | [Terminal provider lookup](journal/provider-routing.md) · [Onion queries](journal/onion-routing.md) · [Iterative routing](journal/iterative-routing.md) · [Directory lifetime](journal/directory-lookups.md) · [Scheduled queries](journal/scheduled-routing.md) · [Authenticated listings](journal/authenticated-advertisements.md) |
| M08b | `[?]` Sustain a publication through successive peer departures | High | Needs demonstration | No complete precedent assumed | M08a | [Routing simulation](journal/provider-routing.md) · [Scheduled replica](journal/follow-replica.md) · [Successive transfers](journal/scheduled-handoff.md) · [Restart recovery](journal/partition-recovery.md) · live verification pending |
| M08c | `[?]` Browse replicated profiles after publisher shutdown | Medium | Depends on reachable copies | Host handoff | M07c, M08b | [Offline resource and handoff checks](journal/replica-reading.md) · [Scheduled XML](journal/scheduled-profile.md) · live verification pending |
| M08d | `[?]` Sustain the IPFS DHT and IPNS updates after starter withdrawal | High | Critical mass unproven | [Public network findings](PRIOR_ART.md#ipv4-and-the-limits-of-the-evidence) | M04c, M08b | [Starter withdrawal simulation](journal/iterative-routing.md) · [Scheduled update](journal/partition-recovery.md) · independent operators pending |
| M09a | `[?]` Establish, approve and block a contact | Medium | Plausible | [Tox implementations and Briar](PRIOR_ART.md#replication-and-communication) | M04a | [Contact policy](journal/tox-contacts.md) · [Handshake](journal/tox-session.md) · [Changed profile contact](journal/contact-hints.md) · transport pending |
| M09b | `[?]` Exchange private one-to-one text | Medium | Plausible | Tox messaging | M09a | [Encrypted packet trial](journal/tox-messages.md) · [Onion trial](journal/onion-chat.md) · [Published relay](journal/published-relay.md) · live transport pending |
| M09c | `[?]` Sustain Tox discovery and messaging after starter withdrawal | High | TCP and DHT compatibility unproven | [Tox evidence](PRIOR_ART.md#tox) | M04c, M09b | [Relay replacement](journal/tox-withdrawal.md) · [Scheduled withdrawal](journal/scheduled-withdrawal.md) · [Authenticated key response](journal/tox-key-response.md) · [Return key lookup](journal/tox-return-key.md) · cold discovery open |
| M10a | `[?]` Opt into presence and typing indicators | Low | Favorable after messaging | Tox events | M09b | [Transient indicators](journal/tox-messages.md) · isolated |
| M10b | `[?]` Offer, accept and cancel a private file | Medium | Plausible | Tox transfers, OnionShare | M09b | [Private file trial](journal/private-file.md) · [One-chunk relay](journal/relay-file.md) · [Multiple chunks](journal/relay-clips.md) · isolated |
| M11a | `[?]` Send recorded voice | Medium | Plausible | File transfer and audio codecs | M10b | Partial · [Clip trials](journal/media-clips.md) · [Short voice relay](journal/relay-clips.md) |
| M11b | `[?]` Send recorded video | Medium | Plausible | File transfer and video codecs | M10b | Partial · [Clip trials](journal/media-clips.md) · [Two-frame relay](journal/relay-clips.md) |
| M12a | `[?]` Exchange private group text | High | Membership design open | Tox groups, Briar forums | M09b | Conditional · [Fixed roster trial](journal/private-group.md) · [Invitations](journal/private-provisioning.md) |
| M12b | `[?]` Deliver a message across non-overlapping sessions | High | Store and consent design open | toxcore-go extensions | M09b | Conditional · [Delayed delivery](journal/private-mail.md) · [Volunteer transfers](journal/private-provisioning.md) |
| M13 | `[?]` Validate supported features through the compiled headless consumer | Medium | Favorable | Apparat shared operations | M08b, M09b | Partial · [Offline consumer](tests/consumer/credentials.go) · [Chat](tests/consumer/chat.go) · [Process trials](journal/headless-processes.md) · [Protocol isolation](journal/contact-hints.md) · [Relay receipt](journal/consumer-relay.md) · [File decision](journal/relay-decision.md) · [Service and consumer costs](journal/service-lifetime.md) · [Consumer gate](journal/consumer-gate.md) · [Publication notifications](journal/publication-notice.md) · [Public directory replay](journal/seed-verification.md) |
| M14 | `[ ]` Hold a live voice conversation | Very high | Uncertain quality | OnionPhone, ToxAV | M09b, M11a | Research |
| M15 | `[ ]` Hold a live video call | Very high | Uncertain quality and load | ToxAV outside our full constraints | M14, M11b | Research |
| M16a | `[ ]` Support group voice | Very high | Uncertain | Group membership and voice studies | M12a, M14 | Research |
| M16b | `[ ]` Broadcast live audio | Very high | Scale unknown | Voice study only | M14 | Research |
| M16c | `[ ]` Broadcast live video | Extreme | May be impractical | No qualifying demonstration yet | M15, M16b | Research |
| M16d | `[ ]` Support group video conferencing | Extreme | May be impractical | No qualifying demonstration yet | M15, M16a | Research |
| M16e | `[ ]` Interoperate with unmodified public Tox clients | Unknown | TCP relay compatibility unverified | Native Tox transport assumptions | M09b | Research |
| M17 | `[ ]` Qualify the stable library and documented profiles | High | Evidence required | Independent review and real devices | M13, all claimed features | Planned |
| M18 | `[ ]` Evaluate lattice-based post-quantum identities and private messaging | Very high | Native interoperability blocked today | [Protocol constraints](docs/ARCHITECTURE.md#post-quantum-migration) | M17 | Research |

**Difficulty** estimates the work to implement and verify a capability.
Low means familiar local behavior, medium means integration across boundaries,
high means substantial original engineering, very high means experimental
performance work and extreme means possible fundamental constraints.
Unknown indicates a compatibility decision precedes estimation.
**Feasibility** is confidence under the combined constraints. A working
analogue elsewhere does not mean the row is implemented here.

Mark a row complete only when the evidence covers its full scope. Use
`[?]` while work is underway or only part of the capability is verified.

**State** distinguishes a bounded baseline, the next unstarted task, planned
work, optional scope and open research. During execution use active, blocked,
verified, deferred or unsupported with a link to the relevant plan or decision
and its evidence. Record the environment for a verified claim. Keep a feature
open when only a narrower test passes. The node currently handles offline publishing and onion identities.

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
  The original command placeholders were replaced in M01.
* M01 covers [ENG-001, API-001 and TST-002](docs/REQUIREMENTS.md#foundation).
  The [completed plan](plans/past/2026-12-30-23-34-11_first-consumer.md)
  delivered the myco package and separate external consumer with Go 1.24.
* Begin [RES-001, RES-002 and RES-003](docs/REQUIREMENTS.md#resources) with
  the first node. Record an empty Go control and a local open/close baseline.
  Exercise cancellation and failed open. Carry these checks forward as each
  resource is introduced. Defer network measurements until a network exists.

**Next handoff.** The [guarded refresh](journal/scheduled-directory.md)
and private service now work together on isolated streams. The
[offline qualification](journal/offline-qualification.md) records the
current build and gaps. Run the [public connectivity check](docs/TESTING.md#public-connectivity-check)
separately from the [destination audit](docs/TESTING.md#network-boundary).
Use controlled peers for failure tests and independent implementations for
interoperability claims. M03b gates deployment. Never implement
local exit operation. Preserve the offline headless consumer.
After isolation, follow the [controlled trial](docs/TESTING.md#first-controlled-trial)
for M04a, M08d and M09c. Assess cold Tox discovery separately. A private
routing substitute needs a product decision.

### M02 through M04 — identity and reachability

* M02 covers [ID-001, ID-002, SEC-001 and PRV-001](docs/REQUIREMENTS.md#identity-and-privacy).
  Generate and load distinct accounts, list them and reopen offline. Round-trip
  one encrypted export to a fresh installation. Prove that missing, damaged
  or incorrect credentials cannot create or replace an identity.
  Review the [account model](docs/ARCHITECTURE.md#account-model) and resolve custody and loss semantics before preserving real user data.
* M03 covers [NET-001, NET-002 and NET-003](docs/REQUIREMENTS.md#network-and-discovery).
  Exercise M03a in isolation. M03b gates application traffic outside bounded tests. Show a reachable service,
  then remove connectivity. Require the [network boundary checks](docs/TESTING.md#network-boundary)
  even on retries. Test permitted outbound TCP through an existing exit
  separately from onion-only operation. A connection to the wrong destination fails the milestone.
* Apply [INT-004](docs/REQUIREMENTS.md#messaging-and-tox) from M03 through
  M09. Qualify [each protocol independently](docs/ARCHITECTURE.md#protocol-independence)
  as it becomes available and both together before claiming combined support.
  M04a exercises reachability independently for each protocol. Its common
  milestone does not require a shared discovery implementation.
* M04 covers [DSC-001](docs/REQUIREMENTS.md#network-and-discovery) and
  [SEC-002](docs/REQUIREMENTS.md#identity-and-privacy). Introduce two isolated
  peers, authenticate the expected identities, reject an unauthorized
  operation, lose connectivity and reconnect. Demonstrate an alternate
  introduction when the first peer disappears.

M04c covers [DSC-003](docs/REQUIREMENTS.md#network-and-discovery).
Test [automatic participation](docs/ARCHITECTURE.md#active-participation)
under load, suspension and shutdown. Verify introductions on reachable hosts
and native discovery when HTTP is unavailable. No privileged directory.

### M05 through M07 — publish and follow

* M05 covers [STO-001 and STO-002](docs/REQUIREMENTS.md#storage-and-publishing).
  Store an object offline and fetch it remotely. Interrupt the transfer, then
  retry with wrong bytes. Confirm that no incomplete object becomes readable.
* M06 covers [INT-001, PUB-001, PUB-002 and PUB-003](docs/REQUIREMENTS.md#storage-and-publishing).
  Publish two feed revisions with one enclosure. Check independent parsing,
  stale and conflicting records, archive access and expiry.
* M07 covers [REP-001 and REP-002](docs/REQUIREMENTS.md#replication) and
  [PRV-002](docs/REQUIREMENTS.md#identity-and-privacy). Follow, pin, restart,
  unpin, serve by choice, fill an allowance, unfollow and release only the intended
  claims. Compare the view from a second peer before and after consent.

### Public reading and participation

* M06c covers [WEB-001 and WEB-003](docs/REQUIREMENTS.md#public-reading).
  Generate a navigable public snapshot with optional contact metadata.
  Compare RSS with and without browser XSLT, then inspect the same items through the public Go API.
* M07c covers [WEB-002](docs/REQUIREMENTS.md#public-reading). Exercise the
  [read-only service](docs/ARCHITECTURE.md#public-reading) from Tor Browser.
  Confirm no private exposure or retrieval of unapproved remote content.
* M08c covers [WEB-004](docs/REQUIREMENTS.md#public-reading). Repeat the
  handoff in browser views, then test the limits of IPFS reachability.
  Independent external redistribution remains outside the core.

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

### Critical mass

M08d and M09c share the research question in
[DSC-004](docs/REQUIREMENTS.md#network-and-discovery). Can ordinary nodes keep
each DHT useful without the original operators? Evaluate IPFS provider and
IPNS routing separately from Tox discovery and relaying. Compatibility comes
first. More participants cannot convert UDP into an onion stream or make
an unreachable IPv4 bootstrap address usable.

Start with three reachable nodes and two clients. Add replacements, remove
the original starters and measure both recovery and fresh joins through
new introductions. Use the [trial protocol](docs/TESTING.md#critical-mass-trials)
to publish a separate result for each network. A private trial can establish
viability even if public interoperability remains unknown. If either trial
fails, document the minimum missing role or protocol change. Keep exits
disabled throughout and retain independent progress on the other network.

### M09 through M13 — communications and integration

* M09 covers [INT-002, MSG-001 and MSG-002](docs/REQUIREMENTS.md#messaging-and-tox).
  Establish a contact, exchange confidential text, retry after an ambiguous
  disconnect and block the contact. Report the actual compatibility level.
* M10 private file transfer uses the messaging path independently of IPFS.
  M10 covers [MSG-003 and MSG-004](docs/REQUIREMENTS.md#messaging-and-tox).
  Check indicator expiry independently of an accepted, rejected or cancelled file.
* M11 covers [AV-001 and AV-002](docs/REQUIREMENTS.md#recorded-and-live-media).
  Demonstrate delayed playback under a size limit and refusal of malformed media.
* M12 covers [MSG-005 and MSG-006](docs/REQUIREMENTS.md#messaging-and-tox).
  Test group removal and offline storage independently. Specify who holds
  ciphertext, how long and how actual receipt is distinguished from storage.
* M13 covers [API-002](docs/REQUIREMENTS.md#release). Consolidate the
  headless scenarios added at each milestone. Compile the actual package
  into the external consumer. Run multiple nodes, publish, follow, pin,
  disconnect, read offline, unpin, exchange messages and shut down. Verify
  failures and recovery for each supported capability. A private import or
  direct database workaround reveals a missing public operation.
* [myco-app](https://github.com/cjtrowbridge/myco-app) is the independent
  graphical consumer. Compare its results when integrated and report that
  evidence separately. M13 requires no terminal UI, desktop or mobile build.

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
Never operate an exit or bypass Tor to pass a trial.

### M17 — stable release

Apply [REL-001 and REL-002](docs/REQUIREMENTS.md#release) and
[release qualification](docs/TESTING.md#qualification). Publish the supported
API, migration and recovery procedure, limits, tested profiles, independent
review results and outstanding risks. Treat Linux, Windows, macOS and Android
and amd64, arm64 and smaller ARM systems as candidates. Select actual
combinations by evidence. A stable publishing and messaging release can ship
without successful live media or public Tox interoperability.

### M18 — post-quantum migration

Defer this research until after the first stable release. M02 keeps the
existing account model. Tor v3 embeds an Ed25519 public key in each onion
address. Current Go libp2p peers and public IPNS validators lack a common
lattice-based identity and signature format. Changing our keys alone would
leave existing peers unable to recognize or verify them.

Recheck upstream support before designing a migration. If native support is
still missing, evaluate additional Myco signatures on publication roots and
a reviewed hybrid key exchange for private messages separately. Use
[PQ-001](docs/REQUIREMENTS.md#post-quantum-research) to document exactly
which protections each client gains and which still depend on upstream work.

## Decisions to investigate early

| Before committing to | Compare or demonstrate | Decision if evidence is weak |
| --- | --- | --- |
| M01 distribution | [Licensing goals](PRIOR_ART.md#project-licensing), consumer import path, dependency and binary costs | Keep examples provisional and defer a stable distribution claim |
| M02 identity | [Ownership](docs/ARCHITECTURE.md#ownership), continuity after device loss, rotation and correlation risks | Restrict initial scope and describe recovery limits |
| M03 transport | [Pure-Go feasibility and destination isolation](docs/ARCHITECTURE.md#network-boundary) with an independent review plan | Record a blocker if either constraint fails |
| M03 and M09 public networks | [Onion entry point research](PRIOR_ART.md#onion-network-evidence) and separate end-to-end transport trials | Record unverified public access and scope controlled trials separately |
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
