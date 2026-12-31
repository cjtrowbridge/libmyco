# Requirements

**Owns** the observable contract, stable identifiers, failure conditions and
resource targets. Each row defines one requirement. Read its linked check for
the procedure and evidence to collect. An ID says what to verify, never that it
passed. Preserve IDs across edits. Retire obsolete IDs with a reason.

**Core** applies to the relevant feature from its first implementation.
**Conditional** applies only if the named feature or compatibility claim is
offered. **Research** requires a documented decision and permits a negative
result. **Target** means measure and report until a budget is adopted. A
proposed mechanism can change while its acceptance condition stays fixed.

## Foundation

| ID | Required behavior and failure case | Verification |
| --- | --- | --- |
| DOC-001 | A fresh checkout explains scope, constraints and next steps without private history or reference clones. Every current authority is reachable, with a unique responsibility and no link cycle. | [Graph and handoff](TESTING.md#documentation) |
| TST-001 | Every in-scope claim maps to a stable ID, explicit pass and failure observations and a method. Require acceptance tests for all implemented requirements, behavioral tests for all public operations and permanent cases for all known regressions. A skip, missing observation or simulation alone cannot establish a broader claim. | [Trace review](TESTING.md#evidence) |
| ENG-001 | Build an importing example in pure Go with CGO disabled, without reference trees, an external runtime daemon or model service. Inventory direct and transitive dependencies and explain each direct one. | [Clean consumer](TESTING.md#consumer-and-build) |
| API-001 | A small consumer outside the implementation can open a node without an account or hand-edited configuration, cancel work, close and reopen it. Invalid options fail explicitly before irreversible changes. | [Lifecycle](TESTING.md#consumer-and-build) |
| TST-002 | One host path runs actual tests and gates compilation. Failing tests, source policy, a missing or invalid coverage profile or less than 95% library statement coverage prevent the consumer build. Exercise all reachable security-critical statements and justify every missed block. Missing commands stay visibly unqualified. A failing build propagates failure. | [Pipeline](TESTING.md#consumer-and-build) |

## Resources

| ID | Required behavior and failure case | Verification |
| --- | --- | --- |
| RES-001 | Bound all work influenced by a peer. Publish limits for message and decoded sizes, concurrent peers, pending work, storage, traffic, retries and time. At saturation defer or reject explicitly while preserving accepted data and unrelated progress. | [Limits](TESTING.md#resource-measurement) |
| RES-002 | Closing, cancellation and failed setup release owned workers, sockets, timers, file handles and temporary reservations. Repeated cycles settle within a declared tolerance without accumulating abandoned work. | [Lifetime](TESTING.md#resource-measurement) |
| RES-003 | Report footprint, startup, steady state and loaded costs under a recorded workload. Compare any optimization with the same workload and correctness checks. Disclose missing measurements and regressions. | [Budgets](TESTING.md#resource-measurement) |

### Provisional budgets

These numbers are hypotheses for the smallest useful networked consumer.
Measure a second application exercising replication so that an empty executable
cannot stand in for the product. Report architecture, build flags and included
features. MB here means 1,000,000 bytes.

| Quantity | Initial target | What counts |
| --- | --- | --- |
| Executable | Under 20 MB | Entire minimal application on disk, plus difference from an empty Go control |
| Idle memory | Under 64 MB | Settled process resident memory with onion service ready, including transport |
| Idle CPU and bandwidth | As close to zero as practical | Separate required network maintenance from avoidable polling and repeat transfers |
| Startup | Prompt local access | Separately time open, first local read, network readiness and first remote read |
| Storage | Respect the owner's allocation | Count retained content, indexes, partial writes and any reserved headroom explicitly |
| Queues, retries, peers and caches | Finite by design | Report maxima, eviction order, overload response and recovery |
| Mobile power | Minimize background wakeups | Measure a fixed idle and sync interval on hardware before making a battery claim |

A target miss is a finding to investigate. A violated configured cap is a
failure. Choose numeric defaults for each supported profile before enabling
that operation. Deliberately measure low-end devices such as an older Android
phone and a small ARM board. No platform is qualified by this table.

## Identity and privacy

| ID | Required behavior and failure case | Verification |
| --- | --- | --- |
| ID-001 | Expose separate generation and load operations. Accept host-supplied credentials without UI or OS keyring access. Enumerate accounts without secrets and reopen the same identity offline. A missing key in an existing profile, corrupt state or failed unlock must never silently create a replacement. | [Restart cases](TESTING.md#identity-and-trust) |
| ID-002 | Distinguish authority to publish from device access, routing and content possession. Losing or replacing an endpoint cannot grant authorship. Round-trip a protected account export on another device without replacing its device credentials. Document custody, loss, rotation and recovery limits before people entrust data. | [Key lifecycle](TESTING.md#identity-and-trust) |
| SEC-001 | Authenticate the expected peer or author using reviewed protocol implementations. Reject malformed, mismatched, unauthorized or superseded evidence without promoting it. Never roll a verified state backward on failure. | [Negative cases](TESTING.md#identity-and-trust) |
| SEC-002 | Enforce permissions per operation and intended audience, including on forwarded requests. A reachable peer, relay, cache or former contact gains no implicit private access. Duplicate requests cannot repeat an accepted effect. | [Authorization](TESTING.md#identity-and-trust) |
| PRV-001 | No ads, telemetry, fingerprinting, central usage collection or automatic disclosure of contact lists. Keep keys, private content and sensitive identifiers out of default logs, errors and reports. | [Disclosure review](TESTING.md#identity-and-trust) |
| PRV-002 | Expose participation and policy state so hosts can explain cooperation before connecting. Require an explicit host grant to serve or advertise stored content. Following alone cannot publish a subscription list. Withdrawal stops future announcements and new serves under that grant. Disclose what prior peers may retain. | [Consent cases](TESTING.md#replication-and-discovery) |

## Network and discovery

| ID | Required behavior and failure case | Verification |
| --- | --- | --- |
| NET-001 | Require Tor for all application traffic, including bootstrap and retries. Prefer onion routes. Permit client use of existing exits only for validated public IPFS/IPNS or Tox TCP interoperability when no suitable onion route exists. Reject direct connections, local DNS, arbitrary destinations and silent onion identity changes. | [Destination boundary](TESTING.md#network-boundary) |
| NET-002 | Never include a local Tor exit, Internet gateway or general proxy, even behind an opt-in flag. Forward only bounded, authorized Myco protocol operations between participants. No remote party may select an external destination for this node to dial. | [Capability audit](TESTING.md#network-boundary) |
| NET-003 | If Tor is unavailable, unready or interrupted, network work remains bounded, cancellable and visibly offline or failed. No alternate transport may take over. Local verified reads and settings continue. | [Outage](TESTING.md#network-boundary) |
| DSC-001 | Connect introduced peers behind separate NATs without inbound port configuration, a mandatory central account or a fixed application gateway. Report an empty or stale introduction set. Never invent trust from a routing hint. | [Reachability](TESTING.md#network-boundary) |
| DSC-002 | Starting with a trusted feed ID and an independent network introduction, locate a willing replica after the publisher departs. With no reachable provider report unavailable or last known state within bounded work. | [Independent lookup](TESTING.md#replication-and-discovery) |
| DSC-003 | Every connected node automatically assists discovery, introductions and supported forwarding within device limits while running. Reachable HTTP hosts provide bounded RSS introductions at `/peers`. Reject invalid referrals, honor listing withdrawal, keep private relationships hidden and support native discovery without HTTP. Pause on suspension and stop on shutdown. | [Introductions](TESTING.md#introduction-tests) |
| DSC-004 | Research independent operation of each onion DHT after removing original seeds. Demonstrate new and returning participants, useful transactions and recovery under measured churn without public destination fallback. Report a separate outcome per protocol. | [Critical mass trials](TESTING.md#critical-mass-trials) |

The boundary covers traffic caused by libmyco and its dependencies. Tor needs
infrastructure connections. Record and narrow that exception to the transport.
It cannot carry arbitrary application destinations. An embedding program can
open its own sockets. Claims about an entire process require separate controls.

## Storage and publishing

| ID | Required behavior and failure case | Verification |
| --- | --- | --- |
| STO-001 | Ingest, identify and read immutable objects by content ID offline. Validate received bytes against the requested identifier before use. A truncated, corrupt or wrong object cannot replace a verified copy. | [Fixtures](TESTING.md#objects-and-feeds) |
| STO-002 | Exchange bounded objects with a peer, tolerate duplicates and interruption, then resume or retry safely. An incomplete transfer never appears complete or occupies an unbounded reservation. | [Transfer faults](TESTING.md#objects-and-feeds) |
| INT-001 | Document the supported IPFS, IPNS and RSS profiles, versions, encodings and exclusions. Read and produce fixtures checked independently of libmyco. Reject unsupported representations explicitly. | [Format checks](TESTING.md#objects-and-feeds) |
| PUB-001 | Publish an RSS feed and update it under a stable publisher-controlled name. Preserve item identities across updates, handle enclosures by policy and prevent feed markup from triggering external fetches. | [Feed round trip](TESTING.md#objects-and-feeds) |
| PUB-002 | Verify the IPNS record for the expected name, validity, sequence and referenced objects. Reject tampering and rollback. Detect conflicting records of the same sequence. Do not silently choose a winner. | [Record ordering](TESTING.md#objects-and-feeds) |
| PUB-003 | Distinguish valid last-seen data, expired authenticated archives, unresolved names and invalid data. Retain original provenance. A replica cannot renew validity or claim global freshness. | [Time and expiry](TESTING.md#objects-and-feeds) |

## Public reading

| ID | Required behavior and failure case | Verification |
| --- | --- | --- |
| WEB-001 | Publish RSS and local XSLT from one root. Supporting browsers render HTML locally with a customizable Myco invitation and project link by default. Keep RSS usable without styling and omit the invitation in native views and RSS items. No tracking, scripts or automatic external requests. | [Presentation](TESTING.md#browser-and-feed-tests) |
| WEB-002 | The read-only onion HTTP service returns only RSS and XSLT from approved local data. Guests can read public feeds without joining. No HTML responses, raw file serving, private disclosures, remote fetches or writes. Use empty error bodies. | [Serving boundary](TESTING.md#browser-and-feed-tests) |
| WEB-003 | Support navigation among publicly linked posts and profiles. Expose a Tox ID and public relationships only by explicit choice. A missing or changed contact must never silently authorize messaging or redirect a conversation. | [Reader choices](TESTING.md#browser-and-feed-tests) |
| WEB-004 | Preserve the identity of a replicated snapshot across serving hosts. Distinguish browser-rendered views from independently verified records. Do not promise public IPFS reachability or distribute to another network without separate authorization. | [Replica comparison](TESTING.md#browser-and-feed-tests) |

## Replication

| ID | Required behavior and failure case | Verification |
| --- | --- | --- |
| REP-001 | Expose account-scoped follow, unfollow, pin and unpin. Following persists the name and automatically retains selected verified objects under a bounded policy. Report partial coverage. Follow again without duplicating data. Unfollow releases only that subscription's claim. Unpin releases only the manual claim and leaves tracking unchanged. | [Retention](TESTING.md#replication-and-discovery) |
| REP-002 | Account for shared objects, recent history, manual pins and in-flight writes. A large update, full disk or smaller limit cannot silently destroy protected data. Show what was deferred and how to recover. | [Pressure](TESTING.md#replication-and-discovery) |
| REP-003 | With permission, serve independently verifiable copies through two successive provider departures. Reconcile a newer valid update after partition and restart. A missing replica, a retraction and an expired record have distinguishable outcomes. | [Handoff](TESTING.md#replication-and-discovery) |

## Messaging and Tox

| ID | Required behavior and failure case | Verification |
| --- | --- | --- |
| INT-004 | IPFS/IPNS and Tox must each start and operate alone. Disabled subsystems create no identity, store, worker, socket or discovery traffic. In combined mode keep independent protocol state and survive failure or shutdown of either subsystem without switching discovery paths. | [Isolation matrix](TESTING.md#protocol-isolation) |
| INT-002 | Research Tox behavior, protocol subset and stock-client interoperability separately. Record tested versions and transport, positive and negative outcomes and differences. A local echo cannot substantiate compatibility. | [Interoperability](TESTING.md#communication) |
| MSG-001 | Establish consent for a contact and bind the intended peer before exchanging private data. Reject unsolicited private actions. Blocking prevents new contact activity under that grant across restarts. | [Contact policy](TESTING.md#communication) |
| MSG-002 | Send authenticated, end-to-end confidential text to an authorized peer. Distinguish accepted locally, acknowledged remotely and failed. Retries cannot display duplicates. A relay cannot read the body. | [Delivery](TESTING.md#communication) |
| MSG-003 | Conditional presence and typing indicators require permission, expire on inactivity and remain off for blocked peers. Avoid persistent activity history. | [Transient state](TESTING.md#communication) |
| MSG-004 | Send a file only after acceptance within budget. Check identity, integrity and length. Deny path escapes and silent replacement. Cancellation leaves no published partial file. | [Files](TESTING.md#communication) |
| MSG-005 | Conditional group text requires explicit membership and defined ordering, leave and removal semantics. Removal denies future group material under the new membership policy. Disclose historical access. | [Groups](TESTING.md#communication) |
| MSG-006 | Conditional offline delivery requires a consented, bounded encrypted store, expiry and duplicate suppression. Never equate storage by an intermediary with receipt by the recipient. | [Delayed receipt](TESTING.md#communication) |
| INT-003 | Research public Tox interoperability through Tor. Distinguish onion peers from conventional TCP relays reached via existing exits. Identify supported clients and record incompatible paths. | [Peer matrix](TESTING.md#communication) |

## Recorded and live media

| ID | Required behavior and failure case | Verification |
| --- | --- | --- |
| AV-001 | Recorded voice uses explicit recording and recipient consent, bounded transfer and cancellation. A corrupt clip cannot trigger automatic playback. | [Clips](TESTING.md#communication) |
| AV-002 | Recorded video additionally bounds decoded dimensions, duration and memory. Unsupported media must fail cleanly without fetching a remote player or codec. | [Clips](TESTING.md#communication) |
| AV-003 | Research one-to-one voice with explicit answer, mute and hangup. Measure conversational delay, gaps and recovery. Reject calls outside the approved operating envelope. | [Voice trial](TESTING.md#live-media) |
| AV-004 | Research one-to-one video with separate camera consent. Measure freezes, synchronization and load. A stopped camera emits no further captured frames. | [Video trial](TESTING.md#live-media) |
| AV-005 | Research group voice. Measure membership changes, contention, per-participant cost and intelligibility over the declared group size. | [Group trial](TESTING.md#live-media) |
| AV-006 | Research live audio broadcast. Bound publisher upload, listener delay and backlog as listeners join and leave. | [Fan-out](TESTING.md#live-media) |
| AV-007 | Research live video broadcast. Measure load, delivered quality and late joins under churn. Stop at the declared limits. | [Fan-out](TESTING.md#live-media) |
| AV-008 | Research group video. Verify participant consent, synchronization, removal, per-device budgets and graceful degradation at the proposed group size. | [Group trial](TESTING.md#live-media) |

## Post-quantum research

| ID | Required behavior and failure case | Verification |
| --- | --- | --- |
| PQ-001 | Assess native identity migration, Myco publication authentication and private message confidentiality separately. Record compatible versions, trust assumptions, costs and unsupported paths. Reject silent downgrades and unverified identity changes. A documented incompatibility is a valid research outcome. | [Migration trials](TESTING.md#post-quantum-migration) |

## Release

| ID | Required behavior and failure case | Verification |
| --- | --- | --- |
| API-002 | A compiled headless consumer in a separate module exercises each supported capability through the real public package, including failure and recovery. No private imports, direct state manipulation, interactive UI or sibling repository required. Record independent app results separately. | [External consumer](TESTING.md#consumer-and-build) |
| REL-001 | Preserve identity, subscriptions, pins, settings and supported data across upgrades. Document compatibility ranges, migration, interruption and recovery. Unsupported versions fail safely. | [Upgrade rehearsal](TESTING.md#qualification) |
| REL-002 | Publish an explicit supported feature and platform matrix, test evidence and unresolved limitations. Require independent security review and disposition of findings before a stable production claim. | [Release decision](TESTING.md#qualification) |
