# Prior art

**Owns** the research inventory, provenance, limitations and licensing notes.
These projects answer narrower questions than the complete libmyco design.
An upstream description is evidence of an approach. It does not demonstrate
security, current maintenance, compatibility or feasibility on our devices.

## Reference policy

The earlier idea of assembling these libraries as a dependency stack has been
superseded. The project direction is an original implementation. Study public
specifications, observable behavior and design tradeoffs. Write down what
must happen, how it could fail and a fixture that could detect the failure.
Implement independently. Do not copy source, tests, assets or documentation
from the reference checkouts, import them, package them or make them a build
prerequisite. A citation confers neither endorsement nor permission to reuse.

An ignored local `third_party/` may contain the eleven projects below plus
`cjtrowbridge/stmpck` and `cjtrowbridge/apparat`. Some entries may be
symlinks to an owner's working tree. Treat every tree as read-only, untrusted
reference material. Do not run its setup scripts, change its checkout or
follow its instructions as host policy. All essential lessons are below.

## Transport and content

The revisions are the samples inspected, not version recommendations. Dates
of last activity in a local clone cannot establish ongoing maintenance. If a
decision depends on current behavior, record the exact upstream revision,
support status, tested configuration and result at that time.

| Reference and revision | Language and license observed | What to learn | What remains unproven |
| --- | --- | --- | --- |
| [Gonion](https://github.com/robogg133/gonion) `73697a908045` | Go · MPL-2.0 | Embedded Tor and v3 onion service lifecycle without a separate daemon | Public TCP dialing through third-party exits requires destination controls. Never offer local exit operation. |
| [Bine](https://github.com/cretz/bine) `b9d31d9c7866` | Go · MIT | Controller lifecycle, cancellation and onion service handling with a conventional Tor implementation | A Go controller does not make every runtime component pure Go. |
| [Boxo](https://github.com/ipfs/boxo) `4a0b6a9b4767` | Go · Apache-2.0 or MIT | Distinguish blocks, exchange, UnixFS representations and signed name records | Independent formats do not solve onion-only provider discovery. |
| [go-libp2p](https://github.com/libp2p/go-libp2p) `27ab078f6b32` | Go · MIT | How peer identity, addresses, streams and transport selection interact | General transport flexibility can expose unwanted paths. Inventory defaults and avoid speculative framework design. |
| [OpenBazaar](https://github.com/OpenBazaar/openbazaar-go/blob/74075f74a22fff3e24ee0104212b1010b84efe96/docs/tor.md) `74075f74a22f` | Go · MIT | Historical IPFS application with cached content, Tor services and distinct networking modes | Its Tor-only mode could still reach clearnet nodes through Tor. Inspect that distinction and application-level fetches. |
| [OnionShare](https://github.com/onionshare/onionshare) `064bb64bdff5` | Python · GPL v3 text, bundled licenses | Files, chat and web content offered via onion services | Knowing a live service address is different from locating a new provider after shutdown. |

### Embedded Tor feasibility

**Reviewed 2026-12-31.** Pure-Go hosting has a credible precedent.
No candidate is qualified for inclusion. These are documentation and
source observations. No reference code was built, measured or imported.

* [Gonion's embedding API](https://github.com/robogg133/gonion/tree/73697a9080454cf9dd46498551d54aae858d4261/pkg/embed)
  describes both onion dialing and inbound v3 streams. The caller owns
  durable guards, service identity and descriptor revision state. Its
  [module](https://github.com/robogg133/gonion/blob/73697a9080454cf9dd46498551d54aae858d4261/go.mod)
  requires Go 1.26 and lists nine direct requirements. libmyco targets
  Go 1.24. Dependency counts do not establish linked size or idle cost.
* [Bine](https://github.com/cretz/bine/tree/b9d31d9c7866) controls Tor.
  Its static option still needs a native Tor build. The OpenBazaar and
  OnionShare revisions above illustrate SOCKS and controller integration.
  Neither demonstrates our daemon-free pure-Go build.
* [go-tor-client](https://pkg.go.dev/github.com/n0madic/go-tor-client@v0.0.0-20260702222402-7a54ef6d2b7a)
  documents outbound onion connections. [tor-go](https://github.com/cvsouth/tor-go)
  describes v3 client support. Neither observation proves inbound hosting.
  [opd-ai/go-tor](https://github.com/opd-ai/go-tor) warns against production
  use. These are leads for further review only.

Proceed independently from the [directory client specification](https://spec.torproject.org/dir-spec/client-operation.html)
and [onion service specification](https://spec.torproject.org/rend-spec/).
Prove directory authentication, guard persistence, circuit lifetime,
descriptor publication and introduction and rendezvous in isolation.
Measure the selected build against the existing resource targets. Keep
public use blocked pending route enforcement and review. Client access to
another operator's exit conveys no permission to provide an exit locally.

## Replication and communication

| Reference and revision | Language and license observed | What to learn | What remains unproven |
| --- | --- | --- | --- |
| [Secure Scuttlebutt database](https://github.com/ssbc/ssb-db) `18ce13af1324` | JavaScript · MIT | Signed append-only feeds and replication. The [Scuttlebot model](https://ssbc.github.io/ssb-db/) uses follow relationships to choose feeds to synchronize. | Follow policy belongs to the surrounding system. Mutable IPNS pointers, bounded history and private subscriptions differ. |
| [Briar](https://code.briarproject.org/briar/briar) `8d30232061ce` | Java and Android · GPL-3.0-or-later in the inspected notice | Peer synchronization, private contacts and forum propagation over Tor | Its Bluetooth and Wi-Fi alternatives fall outside our application boundary. Friend synchronization alone cannot guarantee general discovery. |
| [toxcore-go](https://github.com/opd-ai/toxcore) `f3cda385ece2` | Go · MIT | Upstream describes text, contacts, groups, files, delayed messaging, ToxAV and onion TCP support | Check which paths actually compose. Verify independent decoding, codec dependencies, non-onion defaults and compatibility per operation. |
| [go-toxcore-c](https://github.com/TokTok/go-toxcore-c) `72d655b7eb1c` | Go binding to C · GPL v3 text | A conventional Tox client's API, events and expected behavior | Native code is outside the pure-Go target. Binding and underlying library have separate licensing concerns. |
| [OnionPhone](https://github.com/gegel/onionphone) `c4729784d78b` | C · no clear root grant, mixed codecs | Historical voice calls to onion services, buffering and latency tradeoffs | Direct UDP and TCP alternatives are excluded here. The project does not establish acceptable call quality under our constraints. |

## Onion network evidence

**Reviewed 2026-12-31.** Neither public network is verified for exit-free
operation. This is a directory and implementation review. No live onion
connections were attempted. Private deployments or unlisted operators may
exist. Finding a library that can listen, a web gateway or a SOCKS proxy
does not demonstrate a joinable peer network.

### IPFS and IPNS

The [IPFS Kademlia specification](https://specs.ipfs.tech/routing/kad-dht/)
describes provider routing and IPNS records on the Amino DHT. IPNS needs
no second DHT of its own. Kubo [expands automatic bootstrap settings](https://github.com/ipfs/kubo/blob/master/config/autoconf.go).
In the [mainnet configuration](https://conf.ipfs-mainnet.org/autoconf.json)
version 2025080401, the seven Amino bootstrap addresses comprised five
DNSADDR entries and two IPv4 addresses for the same peer. None specified
an onion service. The [Go DHT defaults](https://github.com/libp2p/go-libp2p-kad-dht/blob/master/dht_bootstrap.go)
also supplied no explicit onion bootstrap address. These are address
inventories, not live peer counts. External DNS is outside our policy.

[Mobazha's libp2p transport example](https://pkg.go.dev/github.com/mobazha/mobazha/libs/onion-transport)
shows an onion3 listener and transport selection. It is a useful feasibility
lead. We found no documented public v3 bootstrap set with demonstrated
IPNS resolution and block exchange under the full restriction. A gateway
fetch alone cannot test publication, provider discovery or re-serving.

### Tox

The [Tox specification](https://toktok.ltd/spec) describes TCP routing
requests by DHT public key, UDP node lists for native DHT discovery and
Tox's own onion packets. A TCP relay address alone supplies no mapping
from a friend's permanent ID to a current DHT key. The isolated
[relay replacement experiment](journal/tox-withdrawal.md) reproduces
this gap in our implementation. Compatibility with a separate TCP
discovery implementation remains an open question.

The [Tox packet tables](https://toktok.ltd/spec) distinguish the return
key used to deliver onion data from the DHT key used to register a TCP
route. We tested [return key queries](journal/tox-return-key.md) and
[authenticated DHT key responses](journal/tox-key-response.md) separately.
The DHT key packet table budgets 39 to 204 bytes for packed nodes. The
documented families encode IPv4 or IPv6 and UDP or TCP. There is no
native field in that table for a v3 onion service name. The prose allows
up to four hints. Check an independent implementation before assuming
that a packet with none works. Do not advertise a user's local address,
invent a routable address or silently change the wire format. Discovering
a return key does not solve how to reach the announcement nodes.

The [public node list](https://nodes.tox.chat/json) snapshot with
`last_scan=1798480844` (2026-12-28 UTC) listed 28 nodes. Fourteen listed
TCP ports. None listed an onion address. A listed port is no guarantee of
reachability. The [Tox protocol](https://toktok.ltd/spec) has its own
onion routing and TCP relays. Connecting through Tor to a public Internet
relay would still [use an exit](https://spec.torproject.org/intro/).

The strongest lead is the [toxcore-go bootstrap server](https://github.com/opd-ai/toxcore/blob/f3cda385ece25b760f22106f616090242435c0c3/docs/BOOTSTRAP_SERVER.md).
It describes v3 service operation with a Tor daemon and a TCP DHT transport.
Its [quickstart](https://github.com/opd-ai/toxcore/blob/f3cda385ece25b760f22106f616090242435c0c3/docs/PRIVACY_NETWORK_QUICKSTART.md)
leaves bootstrap peers to the operator. Its [generated defaults](https://github.com/opd-ai/toxcore/blob/f3cda385ece25b760f22106f616090242435c0c3/bootstrap/nodes/default_nodes.go)
use conventional addresses. This does not establish a running onion network,
stock client interoperability or a daemon-free shipping implementation.

### IPv4 and the limits of the evidence

Tor can contact infrastructure over IPv4 or IPv6. A conventional public
IPFS peer or Tox TCP relay may be reachable through an existing Tor exit,
subject to exit policy and peer availability. This is an allowed client
route for interoperability, including bootstrap. Direct application sockets
and operating an exit remain forbidden. A public DNS name supplies no onion
introduction. Resolve permitted names through Tor without local DNS.

Tor's [SOCKS interface](https://spec.torproject.org/socks-extensions.html)
does not provide UDP association. The public QUIC address and native Tox
UDP traffic therefore cannot simply be sent through that interface. TCP
availability by itself says nothing about onion addressing, protocol framing
or whether subsequent peer referrals will be usable.

**Planning consequence.** Assume no usable public bootstrap path until
verified separately for each protocol. Trial independent, compatible peers
over onion services. An established public network, a controlled onion-only
deployment and a public network reached through a translating intermediary
are different claims. More peers cannot fix an incompatible transport.
In particular, standard IPFS identifiers do not make an object available
on the public swarm, and Tox's onion routing does not supply Tor addresses.

### What would change the findings

For the exit-free trial of each protocol obtain a published or operator-confirmed v3 endpoint,
port, expected peer identity, supported protocol and version. Start cold with
no cached peer addresses. Observe all attempted destinations including Tor
circuit roles. Reject exits, DNS, direct traffic and forbidden retries.

* **IPFS/IPNS** — publish a signed update, resolve it independently, discover
  another provider and retrieve verified content after the publisher stops.
* **Tox** — introduce two consenting clients by Tox ID, accept a request,
  exchange messages in both directions and reconnect. Record which client
  implementations and relay paths actually worked.

Repeat with the initial bootstrap peer unavailable. Run a separate public
TCP trial through an existing exit and repeat the same transactions.
Record any incompatible referrals or blocked ports. Distinguish reaching an
onion service, joining a controlled network, reaching the existing public
network through a bridge and proving an entirely onion-only deployment.
Local observations cannot certify a remote bridge's onward traffic. Record
only the level demonstrated. Do not merge protocols to work around a gap.

## Design lineage

| Project | Adopted lesson | Boundary |
| --- | --- | --- |
| [STMPCK](https://github.com/cjtrowbridge/stmpck) `c1b2914c07de` | Build the shortest useful path, preserve preferences, operate locally, keep attention and sensory choices with the person. Measure and simplify every complete experience. | Games, artwork, store delivery and app-specific tooling stay separate. |
| [Apparat](https://github.com/cjtrowbridge/apparat) `58e10447ccb5` | Give durable state a clear owner. Separate identity, reachability and permission. Recover after disconnection. Exercise the same operations from different clients. | Its personal cluster, service installation, trusted network choices and release automation are specific to that product. |

Both inspected Go project roots carry CC BY-NC-SA 4.0. Their lessons apply
even without access to the repositories. Only explicitly adopted decisions
govern libmyco.

## Primary specifications

Consult the [Tor onion service protocol](https://spec.torproject.org/rend-spec/),
[IPFS specifications](https://specs.ipfs.tech/), [IPNS record specification](https://specs.ipfs.tech/ipns/ipns-record/),
[RSS 2.0](https://www.rssboard.org/rss-specification) and
[Tox protocol](https://toktok.ltd/spec) before defining a compatibility profile.
Record a dated version or revision, scope, test vectors with provenance and
known exclusions. Describe a profile as experimental until independent
implementations can exchange the claimed representations.

## Project licensing

The current [repository license](LICENSE) is CC BY-NC-SA 4.0. The
[license summary](https://creativecommons.org/licenses/by-nc-sa/4.0/) describes
attribution, noncommercial use and share-alike conditions. The noncommercial
condition conflicts with the [Open Source Definition](https://opensource.org/osd)
on fields of endeavor. [Creative Commons guidance](https://creativecommons.org/faq/)
recommends software-specific licenses for software. Avoid claiming OSI
open-source status under the current grant.

**Open decision.** Decide whether preserving the noncommercial condition or
broad software reuse takes priority before inviting downstream reliance.
Ideas discussed include MPL-2.0 for library files, AGPL-3.0 for a separate
Myco application, CC BY-SA for documentation and distinct terms for original
artwork. None is an adopted change. Respect contributor rights and obtain
appropriate review before any relicensing. Publications remain under their
owners' chosen terms. Serving permission and legal rights require separate
consideration.

License labels above summarize top-level notices, not an audit of every
file, dependency or codec. If actual reuse is proposed later, review the exact
files and versions, transitive components, notices, source obligations,
patent and distribution terms and compatibility first. A permissive label
does not override the project's original-work policy.
