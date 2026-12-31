# libmyco

**Everyone who reads becomes part of the press.**

libmyco is a proposed Go library for peer-to-peer publishing and private
communication. When you follow a publisher, your device can help keep their
work available, even while their device is off.

We want developers to publish RSS feeds, follow signed updates and exchange
private messages through one small Go API. The design combines Tor onion
services, IPFS content addressing and IPNS naming. How far we can support Tox
and live calls within that network boundary is an open question.

**Status — design and tooling.** This checkout contains a working development
bootstrap and a specification. There is no Go module, usable network, security
assessment or downloadable client yet. Start with the [capability table](ROADMAP.md#capabilities)
for estimates, evidence and the next deliverable.

## Run the development bootstrap

Bootstrap checks the local environment, then runs configured tests, source
governance and compilation in order. The [command slots](pipeline.yaml) are
currently empty. A successful run reports **two skips** and proves nothing
about library behavior. These are all the current operator entry points.

| VS Code action | Command from the repository root | Effect |
| --- | --- | --- |
| Bootstrap (F5 or default build task) | `python3 scripts/bootstrap.py --run` | Prepare once, then run the pipeline |
| Bootstrap setup | `python3 scripts/bootstrap.py` | Inspect and repair local prerequisites |
| Bootstrap check | `python3 scripts/bootstrap.py --check` | Inspect without repair, exit nonzero on failure |

On Linux, use Git and Python 3.10+ with venv and pip available. Setup initializes
the pinned framework when missing, uses PyYAML 6 or installs it locally in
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
6. **Cooperate without compulsion.** Make replication a natural part of
   following, with understandable defaults and separate control over serving.
   A follow cannot grant a stranger unlimited disk, battery or bandwidth.
7. **Keep application traffic on onion services.** No exits, direct fallback,
   arbitrary Internet proxying or public swarm requirement. No required
   central application account, domain, hosting provider or operator.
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
            └────────┬─────────┘
          peer and provider discovery
                     │
          onion services over Tor
```

A follower tracks an IPNS name, verifies the publisher's signed record and
pins selected IPFS objects. A copy of yesterday's article can still be genuine
when the signed pointer has expired. See [publication flow](docs/ARCHITECTURE.md#publication-flow).
Tor provides reachability to known onion services. Finding *which* peer
holds a particular object is a separate problem.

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

## What a few lines of Go might look like

This sketch assumes a running application supplies a context and a trusted
feed identifier. Names, signatures and defaults are proposals. It cannot run yet.

```go
package example

import (
    "context"

    myco "github.com/cjtrowbridge/libmyco"
)

func follow(ctx context.Context, id myco.FeedID) error {
    node, err := myco.Open(ctx, myco.Config{DataDir: "./data"})
    if err != nil {
        return err
    }
    defer node.Close()
    return node.Follow(ctx, id)
}
```

Here `Follow` would persist a choice. An application keeps the node open to
synchronize and serve. The [API sketch](docs/ARCHITECTURE.md#developer-experience)
covers publishing, messaging, calls and events. A useful goal is a small social
client in a few hundred lines of Go.

**Myco** is the proposed minimalist, forkable reference application. A terminal
client comes first. Desktop and mobile presentations can follow. Its purpose
is to exercise the same public API as any third-party client, expose friction
and demonstrate interoperability. libmyco is the mycelium. Myco is one mushroom.

## License

The repository carries [CC BY-NC-SA 4.0](LICENSE). The noncommercial condition
limits use. Reconciling that choice with the aspiration for broad free and
open-source adoption is an [open licensing decision](PRIOR_ART.md#project-licensing).
No separate library or application license has been adopted.
