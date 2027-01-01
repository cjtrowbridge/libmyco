# Demoscene engineering

**Owns** implementation choices, cost review and simplification. The goal is
a rich experience from a small, readable program. Count the work left for
the computer, developer, operator and reader. Saving a few lines by moving
complexity into a service, an opaque dependency or mandatory configuration
still costs the project.

A design qualifies only if it preserves correctness, safety, privacy, resource
limits, compatibility and recovery. Among qualifying designs choose the
simplest complete one. If none qualifies, document the obstacle and narrow or
defer the capability. Never weaken the network boundary to meet a benchmark.

## Before writing code

Describe one visible outcome, its owner, the smallest useful test and the
condition for stopping. Sketch the complete path, including errors and
cleanup. Evaluate these options in order.

1. **Remove work.** Can the same result be achieved without the operation?
2. **Remove steps.** Can we avoid an intermediate copy, conversion, round trip
   or coordination point?
3. **Use what exists.** Can a verified object, existing state transition or
   current implementation already answer the question?
4. **Use Go directly.** Try ordinary values, a simple function and the standard
   library. Prefer a clear loop over a framework for one operation.
5. **Implement a small original solution** for project-specific behavior.
   Study public contracts, then write independent tests and code.
6. **Consider a focused dependency** when it materially improves safety,
   interoperability or total cost. For cryptography and other security-critical
   primitives start with reviewed implementations. Never invent a primitive to
   save bytes. Check the production import graph, licenses, build constraints,
   initialization, network behavior, ownership and upgrade burden.
7. **Add machinery only for a measured or demonstrated need.** Name the
   failure it prevents, simpler alternatives, new states, budget and test.

A direct implementation may repeat a few lines. Factor shared behavior once
the callers demonstrably have the same contract and reason to change.
Avoid designing future transports, registries or pluggable engines in advance.

### Period arithmetic dependency

The Tor protocol requires group operations outside the seed-based Go
Ed25519 API. Use [filippo.io/edwards25519 v1.2.0](https://pkg.go.dev/filippo.io/edwards25519@v1.2.0)
for these operations. Its sole module dependency tree uses Go 1.24 and
no native libraries. Retain the [license notice](../licenses/edwards25519.txt).
Pin both module checksums and verify after updates. The protocol logic
remains project code and requires review. Cross-check public derivation
and signature verification independently.

### Tox packet dependencies

The standard library lacks the NaCl box operations in the Tox wire
format. Use [x/crypto v0.48.0](https://pkg.go.dev/golang.org/x/crypto@v0.48.0/nacl/box)
and its [x/sys v0.41.0](https://pkg.go.dev/golang.org/x/sys@v0.41.0/cpu)
CPU support. Preserve the [shared BSD notice](../licenses/go-x.txt).
The next x/crypto release [requires Go 1.25](https://github.com/golang/crypto/blob/v0.49.0/go.mod).
Review linked packages and security updates at each release. Revisit the
minimum Go version if a required fix depends on it. Verify both modules
and the CGO-free consumer. Do dependency maintenance on the module files
and source roots alone. Root-wide recursive scans can include unrelated
local reference trees.

## Default design choices

| Concern | First choice | Evidence needed to add more |
| --- | --- | --- |
| Public API | Small domain operations, safe defaults, useful errors | A real external client cannot express a supported action |
| Integration | Compile a headless program against the public Go package in a separate test module | A new capability needs another observable scenario. Keep test drivers and platform UI outside the package. |
| Types | Concrete values and explicit functions | A real substitution boundary such as storage failure or a controlled clock |
| State | One owner and one durable representation | A derived view has measured value, a size bound and clear invalidation |
| Parsing and transfer | Check bounds first, stream where practical | Buffering improves the measured path within peak limits |
| Concurrency | Direct work with a clear caller and lifetime | Blocking or parallel demand justifies a finite worker count, cancellation and join |
| Queues | Immediate result or explicit backpressure | A real asynchronous handoff needs an owner, capacity, overflow rule and shutdown behavior |
| Background work | React to changes and batch compatible work | Protocol liveness demands a deadline, with a measured idle cost and stop condition |
| Storage | Reuse verified content by ID, track separate retention claims | A duplicate copy is needed for durability or isolation |
| Diagnostics | Local, bounded, redacted observations | Extra instrumentation belongs in test builds unless users need it for recovery |
| Configuration | One safe default per policy with explicit meaningful choices | A user or deployment truly needs to vary the behavior |

Avoid forwarding-only wrappers, service locators, dependency injection
frameworks, speculative plugin systems, hidden global state and gratuitous
serialization. A cache, worker or interface brings failure modes along with
its benefits. Document who clears it, stops it or supplies it when a boundary
genuinely helps.

## Demoscenization review

Make this a short part of every deliverable, including the first working
version. The review can conclude that no change is warranted.

1. Run the applicable positive, negative and recovery tests. Record a comparable
   [resource baseline](TESTING.md#resource-measurement) for the complete path.
2. Trace a real operation from the consumer through shutdown. Ask what can be
   deleted, combined, done once, delayed until needed or skipped when unchanged.
   Look for work proportional to all peers or all history on a single update.
3. Identify the dominant cost and state one hypothesis. Measure bytes, calls,
   allocations, latency, idle activity or cognitive overhead as appropriate.
   Remove work before speeding it up. Change one material variable at a time.
4. Repeat the same checks under the same conditions. Include overload and
   cancellation. A speedup that raises memory beyond the cap fails.
5. Retain, revise or revert. Record the numbers, uncertainty, behavior and
   remaining limitation. Stop when the experience and budgets are met. Avoid
   a second optimization project for a negligible gain.

### Example review

Two followed feeds reference the same verified enclosure. A first version
downloads it twice. Check whether a local ID lookup can eliminate the second
transfer. Count network bytes and peak disk usage with and without the lookup.
Unfollow one feed, interrupt garbage collection and reopen. The other feed
must still work. If an existing content index answers the question, adding a
second cache creates a new consistency problem without improving the result.

## Cost of public reading

Measure RSS and stylesheet bytes, repeat transfers, browser rendering time,
peak memory and idle work with publication disabled. Reuse immutable bytes.
Keep HTML generation entirely in the reader. Avoid a second writable
profile database, browser-specific detection and a web framework for a few
read-only paths. Bound introduction-list size and refresh cost independently
of subscriber count. A large audience does not authorize a larger local budget.

## Keep the process small

Keep the expensive simulation, profiling and reference fixtures in development.
Make the ordinary [feedback cycle](TESTING.md#qualification) fast enough to run
frequently. A detailed test of a subtle rule is often cheaper than defensive
layers in the library. A short example that catches a confusing API may be the
most valuable test.

Use one plan for a coherent outcome. Keep a decision beside its governing
requirement, evidence beside the work and a brief outcome in the journal.
Avoid recurring approval steps, duplicate status tables and task trees created
only to satisfy a template. Split a file when a real responsibility or the
source limit requires it. Never compress statements to evade review.
