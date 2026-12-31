# M01 offline consumer verification

Linux amd64, Go 1.24.4, 2026-12-30. The module is
`github.com/cjtrowbridge/libmyco`. A governed `myco/` subdirectory makes
the public import end in `/myco`. The consumer lives in an independent
module and resolves this checkout by a local replacement. The library has
only standard library dependencies. No reference tree is required.

## Acceptance observations

* ENG-001. Before adding the package, building the external consumer failed
  on its unresolved import. After implementation the Bootstrap command
  `python3 scripts/bootstrap.py --run` passed both vet runs, lifecycle
  tests, race detection, source gates and consumer execution. The default
  consumer exercises open, observation of a live node, close and shutdown.
  The standalone Go dependency list contained only myco outside the standard
  library. Both executables were static. The consumer build metadata recorded
  CGO disabled. Race testing uses a separate CGO-enabled test build.
* API-001. Tests exercise two independent in-memory nodes, expired and
  cancelled setup, missing and invalid directories, 16 concurrent close
  calls, contention, close and reopen. Ten shuffled runs with coverage
  passed with 100% statement coverage on the Linux file. Coverage does not
  prove all failure paths, especially interruption during a filesystem call.
* TST-002. A temporary Git checkout with only the necessary modules, tooling,
  policy and pinned framework passed the staged hook and produced byte-identical
  control and consumer executables with a separate cache. The VS Code task
  arguments matched the launch command. An empty test slot failed configuration.
  Replacing the test with exit 7 or SIGINT propagated 7 or 130. Introducing
  invalid source before the run or during tests stopped the first or second
  source gate respectively. A marker in place of the compiler remained absent
  on all four failures. A simulated compiler exit 8 propagated 8. These were
  local fault-injection checks, separate from the regular test suite.
* RES-001 and RES-002. No persistent worker, queue or socket is created.
  Each directory-backed node owns one file handle and a nonblocking advisory
  lock. After 256 successful opens, competing failed opens and closes,
  descriptor counts in Linux procfs did not grow. A lock coordinates cooperating
  processes only. Use a local filesystem with flock support. Setup checks the
  context around directory acquisition and cannot preempt a blocked kernel call.

## RES-003 and simplification

Run Bootstrap, then compare `artifacts/consumer` and `artifacts/empty`.
With identical trimpath and disabled VCS stamping, including debug information,
the consumer was 1,987,694 bytes against 1,558,842 bytes for the empty Go
program, an increase of 428,852 bytes. The difference includes the consumer
and its standard library imports.

Using the same Go toolchain, CGO disabled and three samples of
`go test -bench=. -count=3 ./myco` after the source gate, an early shutdown
closure using sync.OnceValue cost 320 bytes and 10 allocations per lifecycle
at 219–257 ns/op. Retaining sync.Once directly in the node reduced this to
160 bytes and 2 allocations at 75–77 ns/op on the final run. Keep the simpler
version. The channel and node are the two remaining allocations.

No claim about transport footprint, sustained idle memory, peer traffic,
battery, durable data or non-Linux platforms follows from this baseline.
M02 starts with identity custody, failure behavior and offline recovery.
