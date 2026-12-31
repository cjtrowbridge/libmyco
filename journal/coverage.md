# M01 and M02 coverage review

2026-12-31, Linux amd64, Go 1.24.4, default standard library, CGO disabled
for the coverage run. Library coverage rose from 92.1% to 191/193 statements
(98.96%). Counts exclude the separate benchmark, race run and consumer.
The consumer measured 2,943,884 bytes and the empty control 1,558,842 bytes.

## Uncovered statements

Both are defensive error returns in myco/credentials_linux.go. Keep them
in the denominator. Review again on Go upgrades or changes to key sources.

* Line 41 in protection returns ErrCredentials on AES construction failure.
  A prior check accepts exactly 32 key bytes. The Go 1.24.4 default AES
  implementation accepts that length. Invalid lengths and an all-zero key
  are tested at the package boundary.
* Line 118 in GenerateCredentials propagates an Ed25519 generation error.
  On this target the standard crypto/rand.Reader fills the requested bytes
  or terminates the process on system entropy failure. It supplies no
  recoverable short read. We did not replace process-wide randomness or
  simulate a fatal runtime failure.

## Evidence

The acceptance map in docs/TESTING.md covers the current public operations.
ID-001 and SEC-001 tests now exercise cancellation before activation,
invalid descriptors, a deleted data directory and failed read, write and
link operations. PRV-001 checks that an invalid directory descriptor returns
a generic storage error. These tests check outcomes beyond statement hits.
They do not demonstrate every filesystem failure or security property.

TST-002 threshold tests accept 19/20, reject 18999/20000 and reject malformed
or empty profiles. In a disposable Git checkout with the local framework
and only TestAPI001Defaults selected, Go tests passed but 15/193 statements
failed the gate. The pipeline returned 1 without entering compilation or
creating a consumer. The full offline run passed.
