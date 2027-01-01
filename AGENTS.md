# Working on libmyco

**Owns** contributor and agent routing, change procedure and repository
governance. The two standing priorities are demoscene simplicity and rigorous
verification. Preserve control by the participant, mandatory Tor transport,
onion preference, active cooperation and a permanent ban on operating exits.
Keep local operation useful. This is an original Go library project.
M03a has offline v3 identity support. Never add a local Tor exit or proxy,
even as a disabled mode. Never let remote traffic trigger Internet egress
on a participant's behalf.
Keep app UI, platform credentials and OS permissions in the host. Extend
the headless consumer through public calls as library capabilities land.
The separate myco-app repository is an independent consumer. Never require
its checkout for a library build or test.

## Where to start

The human entry point is `README.md`. Read its foundational promises for
product decisions. This file is the independent task entry point. For any
change, find the relevant [roadmap row](ROADMAP.md#capabilities), follow its
requirement IDs and read only the sections needed for the outcome.

| Task | Route |
| --- | --- |
| Pick up the first Go milestone | [First consumer](ROADMAP.md#first-consumer) and [build checks](docs/TESTING.md#consumer-and-build) |
| Design a public call or consumer scenario | [Developer experience](docs/ARCHITECTURE.md#developer-experience), [first API](docs/REQUIREMENTS.md#foundation) and [consumer requirements](docs/REQUIREMENTS.md#release) |
| Change identity, authorization or logs | [Ownership](docs/ARCHITECTURE.md#ownership), [privacy requirements](docs/REQUIREMENTS.md#identity-and-privacy) and [trust tests](docs/TESTING.md#identity-and-trust) |
| Work on Tor, introductions or providers | [Boundary](docs/ARCHITECTURE.md#network-boundary), [discovery](docs/ARCHITECTURE.md#discovery) and [network cases](docs/TESTING.md#network-boundary) |
| Plan browser access or network growth | [Browser surface](docs/ARCHITECTURE.md#public-reading), [network evidence](PRIOR_ART.md#onion-network-evidence) and [critical mass trials](docs/TESTING.md#critical-mass-trials) |
| Publish, pin or recover a feed | [Publication flow](docs/ARCHITECTURE.md#publication-flow), [retention](docs/ARCHITECTURE.md#retention-and-consent) and [handoff](docs/TESTING.md#replication-and-discovery) |
| Assess Tox or calls | [Compatibility levels](docs/ARCHITECTURE.md#private-communication), [message tests](docs/TESTING.md#communication) and [media trials](docs/TESTING.md#live-media) |
| Choose a dependency or study an implementation | [Reference policy](PRIOR_ART.md#reference-policy) and [design choices](docs/ENGINEERING.md#before-writing-code) |
| Simplify or tune behavior | [Demoscenization](docs/ENGINEERING.md#demoscenization-review), [budgets](docs/REQUIREMENTS.md#provisional-budgets) and [measurements](docs/TESTING.md#resource-measurement) |
| Review documentation or release evidence | [Document checks](docs/TESTING.md#documentation), [evidence](docs/TESTING.md#evidence) and [qualification](docs/TESTING.md#qualification) |

## Authority and links

The README owns intent. The roadmap owns sequence and status. Requirements
own observable acceptance. Architecture owns the design model and open
alternatives. Engineering owns implementation practice. Testing owns methods
and evidence standards. Prior art owns precedent and licensing notes.
The actual license text governs the repository's grant.

Interpret **commitments** as constraints, **decisions** as adopted choices,
**proposals** as candidates, **targets** as measurements pending validation,
and **research** as questions that can end in a documented negative result.
Resolve conflicts at the owning document before relying on a change. Surface
material changes to user commitments for decision. Historical conversations,
journals, sketches, peer projects and past plans cannot authorize a feature.
Keep any local conversation export private and out of Git. Never depend on it.

Maintain this allowed direction for Markdown links. The list specifies levels.
Links may skip levels. No governing file links up or across its level.

| Level | Governing files |
| --- | --- |
| 0 | `README.md` |
| 1 | `AGENTS.md` |
| 2 | `ROADMAP.md` |
| 3 | `PRIOR_ART.md`, `docs/ARCHITECTURE.md`, `docs/ENGINEERING.md`, `docs/REQUIREMENTS.md` |
| 4 | `docs/TESTING.md` |

Use descriptive links directly to the owner's section. Keep definitions
unique and summaries short. Link plans at the active row. Plans can point to
deeper technical details and evidence, never back to a parent as a source of
new requirements. Historical evidence, generated indexes, local inventories,
the build framework and the human checklist do not extend the authority graph.
Extract a new document only when a real subject outgrows its owner. Assign it
a level, a single responsibility and an incoming route in the same change.
Avoid parallel indexes of the same content.

## Working agreement

1. Establish what the user authorized and inspect current work. Preserve
   unrelated changes. Discussion remains read-only. For implementation, use
   one approved plan per coherent outcome, naming its roadmap rows and
   requirement IDs. Record existing approval. Do not plan every future row.
2. State the shortest working path, protected behavior, expected result,
   adverse case, evidence and stopping condition. Keep explicit unresolved
   decisions. A plan cannot promote a research recommendation to a requirement.
3. Work in the host repository. Keep reference checkouts read-only and out of
   source, imports, tests, automation and release packages. Do not rely on
   files from an individual workstation. Never create a branch without
   explicit permission.
4. Demonstrate the behavior and the failure it prevents. Check cancellation,
   privacy and resource cost where applicable. Simplify and retest. Record
   limitations and distinguish simulated from real-device evidence.
5. Update the owner and the affected roadmap rows together. Keep the short
   [human checklist](TODO.md) for immediate work. Preserve historical journal
   entries and append corrections. Move completed plans from `plans/current/`
   to `plans/past/`, repair active links and regenerate indexes. Use
   `plans/future/` for actual deferred work. Leave unstarted rows unplanned.
6. Review the diff, evidence and remaining work. Only commit, publish or push
   when authorized. Keep credentials, runtime data and raw reports out of Git.

Follow the pinned [Agentic Pipelines router](agentic-pipelines/AGENTS.md)
for the applicable task and [plan procedure](agentic-pipelines/playbooks/how_to_create_and_maintain_task_execution_plans.md).
Use deterministic local checks. No model service is needed. If a future task
explicitly needs inference, use the [configuration playbook](agentic-pipelines/playbooks/how_to_configure_local_inference.md)
and the [sample](api.sample.yaml). Never create a local secret from guessed values.

## Build and checks

Use the host [bootstrap dispatcher](scripts/bootstrap.py) from the root.
`python3 scripts/bootstrap.py --check` inspects without repairing.
`python3 scripts/bootstrap.py` handles setup, including a missing pinned
submodule. `python3 scripts/bootstrap.py --run` is the single run path behind
[launch](.vscode/launch.json) and [tasks](.vscode/tasks.json). For failed
prerequisites inspect the reported check, pinned revision, interpreter and
hook path. Preserve customized hooks. Do not bypass the source gate.

* The [pipeline configuration](pipeline.yaml) requires nonempty test and
  compile argument lists. Keep the Go test profile in the current report
  directory. Check the [coverage rules](docs/TESTING.md#statement-coverage)
  and justify each missed block when changing the library. Source governance precedes vet and tests and runs
  again before the consumer build. Race tests alone enable CGO. Keep launch
  and tasks on this single local path. An executable from an earlier run
  cannot qualify a failed build.

* Inspect the terminal and local `reports/<timestamp>/run.json` and `run.md`
  for pipeline stage results. Setup failures precede those reports. Establish
  which stage failed, fix the cause and rerun the affected checks.
* Follow [source governance](agentic-pipelines/references/source_build_governance.md).
  Declare roots and language adapters in [public policy](source-governance.yaml).
  Keep a local README inventory in every source directory, a multiline
  responsibility header per source file, one action per line and at most
  400 counted lines per file. Run the canonical checker before software builds
  and its `--staged` mode before commits.
* The root module exports `github.com/cjtrowbridge/libmyco/myco` from
  `myco/`. The separate `tests/` module imports it via a local replacement.
  Use the package patterns from Bootstrap to avoid scanning reference trees.
  Linux amd64 builds use Go 1.26.12 or later, matching gofmt, gcc for race
  tests, libseccomp.so.2 for the offline test launcher and procfs for descriptor checks and credential storage. Keep the
  toolchain suggestions in both modules aligned. Preserve their Go 1.24.0
  minimum unless an implementation change requires raising it.
  Run `go version` and `go mod download` once to provision the compiler
  and pinned arithmetic module. Check `go mod verify` after dependency edits. Bootstrap
  resolves it with the module proxy disabled, then fixes the selected tools
  on PATH and disables further switching for the pipeline. Build cache
  files stay under `.agentic-pipelines/`.

After plan edits, regenerate and verify the indexes from the repository root.

```sh
python3 agentic-pipelines/scripts/regenerate_plan_indexes.py --repo-root .
python3 agentic-pipelines/scripts/regenerate_plan_indexes.py --repo-root . --check
```

Use the Python environment provisioned by bootstrap for the following
standalone checker commands if the system interpreter lacks PyYAML.

```sh
python3 agentic-pipelines/scripts/check_source_governance.py --repo-root .
python3 agentic-pipelines/scripts/check_source_governance.py --repo-root . --staged
```
