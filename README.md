# libmyco

**A demoscene-simple Golang library designed to turn any app or project into an IPFS-over-Tor RSS pubsub and chat client, with everything built-in. Think peer-to-peer signal + twitter with no servers, authority, or organization.**

libmyco is a proposed Go library for peer-to-peer publishing and private
communication. When you follow a publisher, your device can help keep their
work available, even while their device is off.

We want developers to publish RSS feeds, follow signed updates and exchange
private messages through one small Go API. The design combines Tor onion
services, IPFS content addressing and IPNS naming. How far we can support Tox
and live calls within that network boundary is an open question.

**Status — M03a in progress, local signed feeds verified.** The Linux amd64 consumer opens a
node, generates publishing credentials, reopens them offline and restores
an encrypted export into a separate installation. It can store and verify
[raw IPFS blocks](docs/ARCHITECTURE.md#local-blocks) across restarts and check a separate
v3 onion address and [IPFS Peer ID](docs/ARCHITECTURE.md#account-model) across restarts. An internal [directory verifier](docs/ARCHITECTURE.md#offline-directory-trust)
checks authority certificates, consensus signatures, relay references and advertised keys
and samples initial guards. Each directory-backed node manages a bounded set of isolated circuit links. The node can initialize and refresh an encrypted
directory checkpoint offline using independently supplied pins and signed documents. [Link authentication](docs/ARCHITECTURE.md#offline-link-authentication)
and rendezvous tests use six in-memory three-hop circuits. Two carry a signed service descriptor through a synthetic directory.
The isolated service handshake matches
[Tor’s hs-ntor test data](https://tpo.pages.torproject.net/core/torspec/rend-spec/text-vectors.html). One restricted XML request can traverse those simulated circuits.
The [public introduction feed](docs/ARCHITECTURE.md#active-participation) supports short-lived onion hints offline.
No public Tor connection or listener starts. The [publication API](docs/ARCHITECTURE.md#publication-flow) signs RSS snapshots,
imports public copies and checks revisions offline. [Local retention](docs/ARCHITECTURE.md#retention-and-consent)
tracks subscriptions, pins and separate session sharing grants. A [one-block exchange](docs/ARCHITECTURE.md#local-blocks) traverses a separate simulated onion stream.
The [headless consumer](docs/TESTING.md#consumer-and-build) exchanges signed feeds and private text over test pipes between processes. It checks identical XML across four isolated stores using two simulated [routing caches](docs/ARCHITECTURE.md#discovery). [Tox contacts, encrypted text, private files and recordings](docs/ARCHITECTURE.md#private-communication)
work across isolated stores. A [paired Tox relay](docs/ARCHITECTURE.md#paired-relay-trial) carries a private text and receipt through simulated onion circuits. Experimental [fixed groups](docs/ARCHITECTURE.md#experimental-private-group-text)
and [delayed text](docs/ARCHITECTURE.md#experimental-delayed-text) require private provisioning.
Live IPNS lookup and Tox networking remain planned. Use synthetic accounts
while the format and recovery policy are experimental.
See the [capability table](ROADMAP.md#capabilities) for the next milestone.

## Library and application

This repository builds the Go package. [Myco](https://github.com/cjtrowbridge/myco-app)
is a separate graphical application that will embed it. Any other host can
use the same public API, including a program with no screen.

The host obtains credentials or requests generation, selects accounts,
sets resource and sharing policies and controls the node lifetime. It owns
prompts, biometrics, keyring access, notifications and presentation.
While the host permits execution, libmyco will run the selected Tor,
IPFS/IPNS and Tox services, verify updates, synchronize followed feeds,
manage pins and report progress and failures.

## Run the development bootstrap

Use Git, Python 3.10+ with venv and pip, Go with gofmt and GCC for the
race detector on Linux amd64. Offline tests use the host’s `libseccomp.so.2` and kernel seccomp filters. Both modules suggest **Go 1.26.12** for
development and retain a **Go 1.24.0** minimum. A newer installed Go can
also satisfy the suggestion. See [Go toolchain selection](https://go.dev/doc/toolchain).

Run `go version` and `go mod download` in the repository root before
the first bootstrap. With
automatic toolchain selection enabled, Go can download and verify the
suggested version if needed. For offline setup, install Go 1.26.12 or
newer on PATH and prepopulate the module cache with the pinned
[Edwards25519 module](https://pkg.go.dev/filippo.io/edwards25519@v1.2.0)
and [Go cryptography dependencies](docs/ENGINEERING.md#tox-packet-dependencies).
The node imports the internal Tor package, which uses Edwards25519 for period credentials. Both Go modules pin it. Preserve its
[BSD notice](licenses/edwards25519.txt) in distributions that include it. Bootstrap selects the available toolchain with
module downloads disabled and uses its Go binaries throughout the run.

Bootstrap checks source policy, verifies the [socket controls](docs/TESTING.md#network-boundary), vets both modules and runs unit tests.
The library must reach [95% statement coverage](docs/TESTING.md#statement-coverage)
before the benchmark, race tests and consumer build. Bootstrap rechecks
source policy before compiling and running the static external consumer. The [commands](pipeline.yaml) also build an empty
Go control. Compare their byte counts in the terminal or local run report.
Bootstrap also runs an instrumented copy under socket denial to check
[public operations](docs/TESTING.md#statement-coverage) in the consumer.

| VS Code action | Command from the repository root | Effect |
| --- | --- | --- |
| Bootstrap (F5 or default build task) | `python3 scripts/bootstrap.py --run` | Prepare once, then run the pipeline |
| Bootstrap setup | `python3 scripts/bootstrap.py` | Inspect and repair local prerequisites |
| Bootstrap check | `python3 scripts/bootstrap.py --check` | Inspect without repair, exit nonzero on failure |

Setup initializes the pinned framework when missing, uses PyYAML 6 or installs it locally in
`.agentic-pipelines/venv`, and installs a staged source check in
`.git/hooks/pre-commit`, chaining an existing hook. Custom hook paths require
manual integration. Initial setup may need network access. No administrator
access, inference service or local reference checkout is required.
See [build and failure handling](AGENTS.md#build-and-checks).

## Find a decision

| I want to… | Start here |
| --- | --- |
| See what comes next, including risky Tox features | [Roadmap and decision points](ROADMAP.md) |
| Contribute or pick up an existing task | [Contributor and agent routing](AGENTS.md) |
| Understand what others have built | [Prior art and licenses](PRIOR_ART.md) |
| Compare two implementations | [Engineering and demoscenization](docs/ENGINEERING.md) |
| Trace ownership, trust or data flow | [Architecture](docs/ARCHITECTURE.md) |
| Find an exact acceptance criterion or resource target | [Requirements](docs/REQUIREMENTS.md) |
| Reproduce a claim or qualify a release | [Verification](docs/TESTING.md) |

The eight documents form a directed acyclic graph. Follow links toward
details and start a new question from this index. For example, go from the
[offline milestone](ROADMAP.md#the-offline-publication-demonstration) to
[the replication contract](docs/REQUIREMENTS.md#replication) to
[the test procedure](docs/TESTING.md#replication-and-discovery).
An estimate, code sketch or historical plan cannot change a commitment.

## What would change for a reader?

Alice publishes an article from a phone. Bob follows her and allows his device
to keep and serve recent posts. Alice turns her phone off. Charlie has the feed
identifier and an introduction to the network. He finds Bob, retrieves the
article and checks Alice's authorship independently. Charlie elects to share.
When Bob goes offline, another reader can get the same article from Charlie.

This is the [first decisive demonstration](ROADMAP.md#the-offline-publication-demonstration).
If Charlie needs Bob's address from Alice, we still have a discovery problem.
If Charlie must trust Bob's word about the author, we still have an identity problem.

Traditional hosting gets more expensive as the audience grows. Here, readers
can contribute storage and bandwidth alongside demand. Ten readers might
supply ten copies or none. Retention, consent, discovery, simultaneous outages,
mobile suspension and record expiry all matter. A popular publication can
still disappear. An obscure one can survive on a single willing archive.

## Foundational promises

These commitments guide design decisions. Each is a property to demonstrate
before claiming support.

1. **Demoscene first.** Aim for an unusually capable library that runs on a
   cheap single-board computer or an old phone. Keep the code understandable,
   the binary small and idle work scarce. Simplicity includes what a developer
   has to learn and what an operator has to maintain.
2. **Prove that it works.** Define success and failure before building. Spend
   complexity on independent tests when they protect a simple implementation.
   A smaller binary that loses a post, leaks a destination or breaks recovery
   fails the exercise.
3. **Library first.** One small Go API should take a developer from opening a
   node to publishing or following. Aim for pure Go, no CGO, no external
   runtime daemon, no essential configuration and no privileged client.
4. **Original work with a documented lineage.** Study protocols and precedents.
   Write the integration and project logic here. Keep reference trees out of
   builds. Use established, reviewed security primitives.
5. **People own their participation.** A publisher controls authorship. A reader
   chooses what to follow, display, retain and serve. A device owner controls
   resource limits. Communication needs no commercial justification.
6. **Help while connected.** Every running node helps peers discover one
   another and forwards supported Myco traffic within device limits. Readers
   control which public copies they serve. Closing the node ends its work.
7. **Always use Tor. Prefer onions. Never operate an exit.** Reach Myco
   peers over onion services. For public IPFS and Tox compatibility, a client
   may use another operator's existing exit. No setting may turn this device
   into an exit or allow others to proxy Internet traffic through it.
   No central application account, domain, hosting provider or operator is required.
8. **Respect privacy and attention.** No ads, behavioral tracking, telemetry,
   manufactured urgency or engagement ranking built into the library. Minimize
   what peers and local diagnostics learn. Explain remaining exposure.
9. **Expect interruption.** Preserve useful local reads, identities,
   subscriptions and durable work through disconnection, restart and upgrades.
   Make stale information and incomplete operations visible.
10. **Favor longevity and choice.** Document formats, limits and compatibility.
    Different applications should be able to interpret the same publication,
    offer different moderation and ranking, and include people with different
    hardware and accessibility needs.
11. **Keep the protocols independent.** A publishing application can use
    IPFS/IPNS alone. A chat application can use Tox alone. A client using
    both can offer an optional Tox contact from a public profile. Neither
    protocol takes over discovery for the other.

### Design lineage

STMPCK makes room for rich experiences by minimizing the machinery behind
them. Its short path from opening to playing becomes a short path from import
to participation here. A change in presentation should preserve the user's place.
Apparat treats a collection of devices as resources under explicit ownership.
Its lessons here are durable state, permission independent of reachability,
and recovery when a device returns. Together they suggest a community can
pool capacity while each person retains control. The
[engineering rules](docs/ENGINEERING.md) translate those ideas into review decisions.

## How it fits together

```text
        Myco or any other application
                     │
                public Go API
                     │
        identity, permissions, budgets
            ┌────────┴─────────┐
    publishing and following   private communications
    RSS → IPFS objects         contacts, messages, files
    IPNS → signed updates      Tox compatibility research
    IPFS provider discovery    Tox discovery and relays
             │                           │
    Tor, onion first           Tor, onion first
```

A follower tracks an IPNS name, verifies the publisher's signed record and
pins selected IPFS objects. A copy of yesterday's article can still be genuine
when the signed pointer has expired. See [publication flow](docs/ARCHITECTURE.md#publication-flow).
Tor provides reachability to known onion services. Finding *which* peer
holds a particular object is a separate problem. We have yet to verify
[public onion-only access](PRIOR_ART.md#onion-network-evidence) for either
protocol. The diagram describes the intended design.

## A feed can have many interfaces

| Same publishing mechanism | Possible application |
| --- | --- |
| Short text items, replies and references | Microblog or community discussion |
| Long items and revisions | Blog, newsletter or news reader |
| Image and video enclosures | Gallery, short clips or a video channel |
| Audio enclosures | Podcast or music collection |
| Signed references to versioned files | Project releases and distribution |

RSS is the starting point. Atom, replies, reposts, reactions, citations,
mentions, corrections, retractions, warnings, licensing and membership are
possible extensions. Private conversations have separate access and retention
rules. A reader can switch interfaces without asking the publisher to move.
The publisher owns the publication. The reader chooses the algorithm.

## Read without joining

The onion service will send only RSS and XSLT. A supporting browser applies
the stylesheet locally to display a public profile and posts as HTML.
Visitors can follow public links without joining. Browser support varies
given [XSLT deprecation](https://developer.chrome.com/docs/web-platform/deprecating-xslt).
The same feed works in an RSS reader without the stylesheet. A publisher
can include a Tox contact and public recommendations. A replica can serve
the same publication while the publisher is offline. Every styled feed
carries a small invitation by default, separate from the author's writing.

> **This publication is part of Myco.** Use a Myco client to follow
> this feed and help peers find each other while the app is open.
> You can also share public copies to keep them available.
> Learn about Myco · Open in Myco · [Source on GitHub](https://github.com/cjtrowbridge/libmyco) (external)

Native clients read the feed directly and omit the invitation. No login,
client detection or tracking is needed. A reader with an IPFS client can
browse the static publication if a provider is reachable on their network.
A public IPFS gateway cannot automatically reach private Myco replicas.
See the [browser design](docs/ARCHITECTURE.md#public-reading).

## Growing an onion-only network

Every connected Myco user already uses Tor. A new installation still needs
a reachable introduction. Simply connecting to Tor doesn't make a node
reachable or give it a list of peers.

We plan to start with onion introductions and test access to conventional
TCP peers through existing exits where necessary. As users join, their
nodes automatically help later arrivals find onion peers. Returning nodes
can reuse verified contacts. The two protocols keep their own routing tables.

**Critical mass** means each network can sustain discovery and useful work
over onion services after the original operators leave and exits are disabled.
That may happen at different times for IPFS/IPNS and Tox. It remains a
hypothesis. Public interoperability can remain available independently.
See the [critical mass experiment](ROADMAP.md#critical-mass).

## Try the offline node

The [consumer](tests/consumer/main.go) imports the public package from
a separate [module](tests/go.mod) using a local replacement. Run
`python3 scripts/bootstrap.py --run` to build it, then `./artifacts/consumer`
to repeat the smoke test. Success is silent. The public import includes
`/myco` because the package lives under a governed source directory.

```go
package main

import (
    "context"

    "github.com/cjtrowbridge/libmyco/myco"
)

func main() {
    node, err := myco.Open(context.Background(), myco.Config{})
    if err != nil {
        panic(err)
    }
    err = node.Close()
    if err != nil {
        panic(err)
    }
    <-node.Done()
}
```

The default node uses memory only. Set `Config.DataDir` to an existing
trusted local directory to claim an advisory lock until close. No profile
files are written. A busy directory fails immediately. The context applies
to setup. Call `Close` even if that context later expires. Multiple callers
can close safely and observe completion via `Done`.

For a directory-backed node, call `SetSuspended(ctx, true)` when the host
suspends. Check `Participation(ctx)` for local policy and counts. Resume
with `SetSuspended(ctx, false)` and supply fresh routes. Local reads and
revocation still work during suspension. See the
[participation contract](docs/ARCHITECTURE.md#active-participation).
The current library opens no network connections.

### Offline publishing credentials

See the [compiled example](tests/consumer/credentials.go) and
[credential contract](docs/ARCHITECTURE.md#credential-custody).
Provide an existing private data directory and a random 32-byte key
managed by the host. Generate only on intentional setup. To return, list
accounts and load the expected ID. Never generate automatically on failure.
Protect the recovery key separately from the exported bytes.
Losing the only usable key and backup permanently loses access.

The [onion identity API](docs/ARCHITECTURE.md#offline-onion-identity) is
independent of publishing and requires explicit creation.

The [API sketch](docs/ARCHITECTURE.md#developer-experience) covers planned
operations. The small compiled consumer above is the starting point for
headless integration tests. As features land, tests will exercise the real
package from another module, including failures, restarts and interactions
between peers. Building libmyco requires no graphical application checkout.

## License

The repository carries [CC BY-NC-SA 4.0](LICENSE). The noncommercial condition
limits use. Reconciling that choice with the aspiration for broad free and
open-source adoption is an [open licensing decision](PRIOR_ART.md#project-licensing).
The separate application repository governs its own distribution.
