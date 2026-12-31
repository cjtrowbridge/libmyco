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
| [Gonion](https://github.com/robogg133/gonion) `73697a908045` | Go · MPL-2.0 | Embedded Tor and v3 onion service lifecycle without a separate daemon | Its scope also includes exit dialing. Evaluate whether an onion-only design can exclude that capability and still meet size and review goals. |
| [Bine](https://github.com/cretz/bine) `b9d31d9c7866` | Go · MIT | Controller lifecycle, cancellation and onion service handling with a conventional Tor implementation | A Go controller does not make every runtime component pure Go. |
| [Boxo](https://github.com/ipfs/boxo) `4a0b6a9b4767` | Go · Apache-2.0 or MIT | Distinguish blocks, exchange, UnixFS representations and signed name records | Independent formats do not solve onion-only provider discovery. |
| [go-libp2p](https://github.com/libp2p/go-libp2p) `27ab078f6b32` | Go · MIT | How peer identity, addresses, streams and transport selection interact | General transport flexibility can expose unwanted paths. Inventory defaults and avoid speculative framework design. |
| [OpenBazaar](https://github.com/OpenBazaar/openbazaar-go/blob/74075f74a22fff3e24ee0104212b1010b84efe96/docs/tor.md) `74075f74a22f` | Go · MIT | Historical IPFS application with cached content, Tor services and distinct networking modes | Its Tor-only mode could still reach clearnet nodes through Tor. Inspect that distinction and application-level fetches. |
| [OnionShare](https://github.com/onionshare/onionshare) `064bb64bdff5` | Python · GPL v3 text, bundled licenses | Files, chat and web content offered via onion services | Knowing a live service address is different from locating a new provider after shutdown. |

## Replication and communication

| Reference and revision | Language and license observed | What to learn | What remains unproven |
| --- | --- | --- | --- |
| [Secure Scuttlebutt database](https://github.com/ssbc/ssb-db) `18ce13af1324` | JavaScript · MIT | Signed append-only feeds and replication. The [Scuttlebot model](https://ssbc.github.io/ssb-db/) uses follow relationships to choose feeds to synchronize. | Follow policy belongs to the surrounding system. Mutable IPNS pointers, bounded history and private subscriptions differ. |
| [Briar](https://code.briarproject.org/briar/briar) `8d30232061ce` | Java and Android · GPL-3.0-or-later in the inspected notice | Peer synchronization, private contacts and forum propagation over Tor | Its Bluetooth and Wi-Fi alternatives fall outside our application boundary. Friend synchronization alone cannot guarantee general discovery. |
| [toxcore-go](https://github.com/opd-ai/toxcore) `f3cda385ece2` | Go · MIT | Upstream describes text, contacts, groups, files, delayed messaging, ToxAV and onion TCP support | Check which paths actually compose. Verify independent decoding, codec dependencies, non-onion defaults and compatibility per operation. |
| [go-toxcore-c](https://github.com/TokTok/go-toxcore-c) `72d655b7eb1c` | Go binding to C · GPL v3 text | A conventional Tox client's API, events and expected behavior | Native code is outside the pure-Go target. Binding and underlying library have separate licensing concerns. |
| [OnionPhone](https://github.com/gegel/onionphone) `c4729784d78b` | C · no clear root grant, mixed codecs | Historical voice calls to onion services, buffering and latency tradeoffs | Direct UDP and TCP alternatives are excluded here. The project does not establish acceptable call quality under our constraints. |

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
