# Reproducible socket denial during bootstrap

M03b and M13 partial. NET-001 through NET-003 and TST-002. Replaced
the disposable filter command with a build-host launcher using the
[libseccomp API](https://man7.org/linux/man-pages/man3/seccomp_init.3.html).
Kernel filtering survives exec and applies to the consumer's children.
The positive pipe control exited normally. The two socket creation
controls died with SIGSYS. Pipeline unit tests cover a failed control,
wrapper placement, coverage failure and propagation of consumer failure.

Linux amd64 bootstrap 20270101T010806.167454Z passed source governance,
socket control, vet, six pipeline tests, filtered package suites, benchmark,
race tests, build and filtered external consumer. 4,136/4,177 statements
(99.02%). No library changes. The static ELF consumer remains 6,189,963
bytes, control 1,821,735. The launcher requires host libseccomp.so.2.
No claim of whole-machine or live destination enforcement.
