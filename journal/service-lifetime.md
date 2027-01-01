# Service lifetime and external consumer

M03a M03b M13 RES-001 RES-002 RES-003 API-002 TST-002. Linux amd64, AMD Custom CPU 1772, Go 1.26.12. All programs ran with socket denial. No live operation.

## Isolated worker

Ran TestRES002DocumentLifetime twice without coverage or race instrumentation. After one warm cycle each run, four cycles each alternated retirement and cancellation. Start with an already signed twelve-relay fixture. Register two introductions, prepare and upload sixteen descriptors, wait for both preparations and inject three local idle ticks. Readiness took 38.9–48.2 ms across eight measured cycles. Process RSS sampled after 40 ms idle was 18,928–19,672 KiB including fixtures, Go test infrastructure and all synthetic peers. Each sample had four owned links and eight process goroutines. No extra acquisition occurred. Worker shutdown through owner retirement took 34–98 microseconds excluding fixture teardown. Each cycle settled at six file descriptors and two goroutines after fixture teardown. No links, expiration timer, build or wait remained. This brief experiment cannot qualify long-term CPU, wakeups, power, live latency or network costs.

## Headless program

The separate tests module built with CGO disabled, trimpath and buildvcs=false. Consumer 7,389,253 bytes versus empty 1,821,735, an increment of 5,567,518. go list reported 205 packages including the consumer, with no testdata or reference imports. Ten executions with only PATH inherited took 188–327 ms including the offline launcher, median 247.4 ms. Maximum child RSS was 13,964 KiB including the launcher. A separate race build passed. Merged coverage from a go build -cover probe for ./consumer and the public myco package hit all 93 exported functions and methods and 1931/2581 statements in that package. A hit alone cannot demonstrate assertion quality. The external program still excludes the internal isolated transport workload.

Bootstrap 20270101T023032.105214Z passed including race and compile. 5781/5893 statements with fixtures (98.10%) and 5401/5486 library (98.45%). Two focused race repetitions and the Go 1.24 suite also passed. This change adds only tests and documentation.
