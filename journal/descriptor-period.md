# Period credential checks

M03a partial. With public test seed octets 0 through 31, period 20818
and interval 1440, a disposable Python script used hashlib SHA3-256 and
system libsodium's Ed25519 scalar multiplication. Its public blinded
identity and subcredential match both committed test constants. Go's
standard library verifies the blinded signing certificate, including
rejection after tampering, expiry and substitution.

The standard Ed25519 API cannot accept an expanded blinded signer.
Pinned filippo.io/edwards25519 v1.2.0, BSD-3-Clause, supplies the required
operations and has no other module dependencies. Retained the license
and Go checksums. The module verified locally and the CGO-disabled external
consumer dependency list still contains only the public package, consumer
and standard library. No reference checkout, native binary or runtime
Python dependency was added. This is an offline implementation pending
independent security review and interoperability testing.

Linux amd64 Bootstrap `20261231T235744.991009Z` passed governance, vet,
tests, race, benchmark, CGO-disabled compile and execution. Four extra
channel race passes and Go 1.24.4 tests passed. Coverage 2,033/2,055
(98.93%). One additional defensive self-verification failure would require
a generated signature to fail verification. Other missed statements
are unchanged from the restricted reader. Consumer 3,962,103 bytes,
control 1,821,735.
