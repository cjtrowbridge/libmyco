# Headless process validation

M13 and INT-004 partial. API-002 for supported offline features. RES-003
preliminary measurements only. Linux amd64 Go 1.26.12. No myco-app
integration result. The sibling checkout showed no tracked Go import
of this module. M08b and M09b remain open for actual network delivery.

The compiled reader and a separate author exchanged an approved snapshot
and private messages. The reader refused modified RSS and accepted the
original. A paused acknowledgment blocked a second send. Each process
published a synthetic profile with a contact, locked the publisher while
chat remained active, locked chat and republished without a contact.
A fresh process checked the offline subscription and pin, released both,
then the parent independently verified the empty claims. See the
[scenario matrix](../docs/TESTING.md#consumer-and-build). Private test
keys traveled only through local fixture pipes when needed for restart.

Bootstrap 20270101T005101.153184Z passed governance, vet, tests, race,
benchmark, CGO-free build and execution. 3,764/3,807 statements (98.87%),
same 43 misses. Four extra public package race runs, minimum Go tests,
socket-denied suites and a separately built race consumer passed.
An instrumented build with `-cover -coverpkg=./consumer,github.com/cjtrowbridge/libmyco/myco`
under tests recorded hits for all 85 exported functions and methods
in the public package across three processes. That scenario alone
executed 1,665/2,083 public package statements. The full package suites
supply the additional adverse cases and internal coverage.

With `-trimpath -buildvcs=false` the consumer was 6,165,211 bytes, up
372,443 from the prior test program and 4,343,476 over the 1,821,735 byte
control. Ten entire runs under an inherited socket-denying seccomp filter,
without a display or session environment, took 111–245 ms, median 206 ms.
Maximum reported child RSS was 14,840 KiB. Includes launcher overhead
and concurrent build activity. This measures the offline test workload,
not combined process memory, idle transport, network readiness or power.
