# Architecture

**Owns** the system model, rationale, boundaries and proposed interactions.
M01 implements the offline lifecycle in the public Go package. The remaining
design is prospective. No wire extensions, default quotas or storage engine
have been selected.

The boxes below describe responsibilities. Start with functions in a single
process and separate them only where the behavior warrants it.

## Ownership

| Thing | Authority | What a copy or connection conveys |
| --- | --- | --- |
| Local profile and resource allowance | Device owner | A peer may request work within an existing grant |
| Publisher identity and feed updates | Publisher or explicitly authorized signer | Anyone with the right evidence can verify a version |
| Onion endpoint | Service operator | Reachability to a service, independent of authority over a feed |
| Subscription, retention and serving | Subscriber on each device | Holding an object need not disclose or advertise a subscription |
| Public copy | Device retaining that copy | A reader can preserve old bytes even after a retraction |
| Private contact or group | Participants under the agreed policy | A routing peer gains no membership or read access |
| Application view | Reader and chosen client | Ordering, accessibility, filtering and moderation can vary independently |

Keep a stable identity distinct from the current transport address, even if a
first prototype uses one device. Avoid collapsing publisher, personal, contact
and service keys into a universal identifier. Reuse can correlate activities.
Evaluate established signing and key storage formats, including Ed25519 where
required by the chosen profile. Decide backup, key separation, multi-device
authority, loss, rotation and revocation before promising portable identities.
The owner of a private key can be impersonated if it is compromised.

## Developer experience

The public import is `github.com/cjtrowbridge/libmyco/myco`. M01 provides
`Open(ctx, Config)`, `Node.Done()` and `Node.Close()` on Linux. Setup checks
the caller's context and optionally claims an existing directory using an
advisory lock. The caller owns shutdown. No worker or socket starts.

The table describes the intended larger API. Freeze future signatures only
after trying them in an external consumer.

| Illustrative call | Successful result should tell the caller |
| --- | --- |
| `myco.Open(ctx, config)` | Local state is available. Network readiness is observable independently. |
| `node.CreateFeed(ctx, metadata)` | Which persistent identity controls the feed and what ID to share |
| `feed.Publish(ctx, item)` | Which version was committed locally and whether announcement is still pending |
| `node.Follow(ctx, feedID)` | The subscription is durable, with coverage and serving policy inspectable |
| `node.SendMessage(ctx, peerID, text)` | Which message was accepted and how to observe a later confirmation |
| `node.Call(ctx, peerID, options)` | Whether this requested media profile is supported and whether the peer answered |
| `node.Events()` | Changes such as a verified update, incoming invitation or lost connection |
| `node.Close()` | Owned resources have been released and committed state survives reopening |

The first consumer should try a useful default configuration. Allow explicit
data location, resource limits and consent choices without making a developer
configure Tor circuits, a DHT or a codec. Avoid an arbitrary address dialer.
Model cancellation, timeouts, invalid identities, quota exhaustion, offline
status, unsupported features and verification failure so callers can act on
them without parsing prose.

Decide how a slow consumer learns it missed an event. One candidate is
bounded notifications with a way to inspect durable state again. A missed
notification must never silently lose an accepted message. Test this before
choosing an event abstraction. Keep client rendering, capture devices,
recommendation, purchases and UI policy outside the core.

## Network boundary

A host starts a local node. It can open verified local state before network
readiness. When enabled, the embedded Tor component contacts required Tor
infrastructure and establishes v3 onion service connections. A known service
can be reached through rendezvous without configuring inbound port forwarding.
See the [Tor onion service overview](https://community.torproject.org/onion-services/overview/).

| Boundary | Design consequence |
| --- | --- |
| Application → peer | Accept typed peer, feed and content identifiers. Resolve to allowed onion endpoints internally. Apply policy to every introduced destination, redirect and retry. |
| Tor → infrastructure | Inventory directory and relay connections separately. Restrict them to transport needs. Treat the absence of exit capability as an architectural review item. |
| Forwarding | Only bounded application operations intended for this network. A middle relay is a separate operator decision outside the initial design. No exit or generic proxy mode. |
| Third-party integrations | Inspect defaults such as public discovery, gateways, DNS, address advertisement, UDP, update checks and socket creation. A SOCKS setting alone is insufficient evidence. |
| Host application | Independent network calls and rendering by the host lie outside library enforcement. For whole-process guarantees evaluate OS isolation and separate traffic observations. |

Prefer a narrow implementation that cannot express a forbidden route. A
runtime switch to disable a broader default leaves more paths to inspect.
If no pure-Go approach meets the constraints, record a blocker. A test
reference using a conventional daemon cannot establish the shipping profile.

### Threats and limits

Assume peers may be unavailable, dishonest or able to coordinate. Treat
addresses, record times, sizes, ordering, attachments and claimed roles as
untrusted. Check authority, format and cost before accepting effects. Bound
decoding and outstanding operations. Keep an existing verified version when an
update fails. Private conversations require end-to-end protection independent
of the route. Use established protocols with independent review.

An observer can infer activity from timing, object requests and availability.
Serving a rare object can suggest readership. A peer may keep what it received.
Tor cannot make a compromised endpoint trustworthy. Signing cannot guarantee
truth, safety, global freshness or continuous availability. Document these
limits before asking people to publish or share.

## Discovery

Separate three questions.

1. **Introduction.** How does an empty node meet its first willing peer?
   Begin with an explicit invitation to a known service. A fresh isolated
   participant needs some information from outside its own empty store.
2. **Authority.** How does a reader know which publisher was intended? Start
   with a trusted feed ID acquired independently of the suggested provider.
   Authenticate the record against that ID.
3. **Location.** Which reachable peers can supply the signed record and blocks
   now? A content ID says what to check. It provides no live route by itself.

Compare a bounded exchange of expiring provider hints among introduced peers
with a distributed index confined to onion services. Initial invitations are
useful for tests. A hard-coded address for a replica invalidates the independent
lookup demonstration. Evaluate lookup success, effect of stale hints, retries,
query disclosure, bytes, churn and concentration of trust before choosing.
Check whether all providers can disappear without leaving an endless search.
An honest client may have only a last-known valid version under partition.

## Publication flow

1. Construct a small RSS document with durable item IDs. Treat enclosures as
   separate objects. Decide a portable mapping for content references, links
   and media types before asserting reader compatibility. Never resolve
   embedded web URLs automatically. See the [RSS specification](https://www.rssboard.org/rss-specification).
2. Store immutable bytes locally, producing content identifiers. Specify the
   supported content encoding, block layout, link traversal limits and exact
   bytes covered. Commit complete verified objects before publishing a pointer.
3. Create an authenticated IPNS record naming the new target. Persist the
   signed record, sequence and previous known state. Recover across interruption
   without advertising a missing target or silently reusing a conflicting update.
4. Announce the record and availability within the permitted network. A reader
   checks the intended name, signature, validity and ordering, then verifies
   every selected object. Commit the new view only with a truthful coverage
   description. Keep media progress separate from feed validity.
5. Followers track the **name**, keep the signed evidence and pin selected
   **objects**. Pinning protects local bytes from collection. Advertising,
   transferring, renewing the name and proving freshness are separate acts.
   See [IPNS records](https://docs.ipfs.tech/concepts/ipns/) and
   [IPFS persistence](https://docs.ipfs.tech/concepts/persistence/).

| Observation | Present to the application |
| --- | --- |
| Valid record with required verified data | Latest verified version seen here, time checked and coverage |
| Valid record, missing enclosure | Readable feed with media pending, declined or unavailable |
| Older record or equal sequence with conflicting target | Preserve verified state, surface stale evidence or conflict |
| Expired previously verified record | Historical snapshot with original provenance and expiry, no current resolution claim |
| Unknown time or unreachable peers | Freshness uncertain, retain local view if there is one |
| Retraction in a valid later update | Reflect it in the current view, apply local historical retention policy |

A replica can redistribute Alice's signed evidence but cannot extend its
validity on her behalf. A reader who never received a newer record cannot
know from a signature alone that no newer one exists.

## Retention and consent

Evaluate a default that automatically retains verified text and metadata
within a budget, with a bounded rolling allowance for media and explicit
choice before offering copies to others. Explain the resulting
availability and privacy tradeoff at follow time. Never treat the storage
location or a previous download as consent to redistribute private material.

| Policy candidate | Keep |
| --- | --- |
| Metadata | Feed and text only |
| Recent or rolling | Last N items or a time window |
| Budget | Highest-priority items that fit a byte allowance |
| Complete | Available history up to hard limits, reporting omissions |
| Archive | Explicitly chosen historical versions, including retracted items where permitted |
| Manual | Individually selected items until released |

Account for the same block referenced by several subscriptions. A manual pin
survives unfollow. Withdrawing one sharing grant must not silently preserve
that grant through a cached advertisement. Explain any other active grant.
Reserve space before committing large writes. If protected data alone exceeds
a reduced limit, stop growth and give the owner a recovery choice. Do not
promise deletion from independent replicas.

## Private communication

Keep public publishing separate from private delivery. A public pinning policy
is inappropriate for private attachments. Start with two consenting contacts,
authenticate the intended endpoint and exchange a short text. Define precisely
what an acknowledgment covers. Later add opt-in presence, offers for files,
recorded clips and group membership. An asynchronous mailbox would need a
willing storage peer, encrypted payloads, quotas, expiration, duplicate handling
and a delivery receipt model. Treat that as a separate proposal.

Evaluate Tox on three levels.

| Level | Question | Evidence needed |
| --- | --- | --- |
| Behavior | Can two libmyco clients offer the expected experience? | External-client scenarios and failure behavior |
| Protocol subset | Can an original implementation use documented Tox formats or state transitions within this network? | Versioned profile, independent vectors and explicit deviations |
| Public interoperability | Can a specified unmodified client actually connect and exchange the named feature? | A reproducible exchange satisfying all local network constraints |

Prefer a compatible subset if it meets the constraints. If only equivalent
behavior is practical, describe the difference and seek a product decision
before substituting it for a promised protocol. The [Tox specification](https://toktok.ltd/spec)
includes TCP and UDP. Tox's own onion routing terminology does not imply Tor
onion service support. A TCP relay path alone proves neither destination
isolation nor full interoperability.

## Real-time limits

A recorded clip can arrive late and still have full value. In a call, ordered
stream delivery can hold newer media behind late bytes. More buffering can
smooth playback while worsening conversation. Additional senders and listeners
increase bandwidth and state. Measure each topology separately.

Consider push-to-talk, audio-only, reduced video quality or recorded messages
as explicit alternatives when the intended experience fails. No automatic
direct connection, forced camera start or unapproved switch in privacy policy.
The most useful research outcome may be a precise account of what cannot be
delivered on a given device or path.
