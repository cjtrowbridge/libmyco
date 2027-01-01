# Consent and bounded private files

M10b and M13 partial. MSG-004, SEC-002, RES-001 and RES-002.
Used the [Tox Messenger file layouts](https://toktok.ltd/spec) in
two separate stores and the compiled consumer. One offer per session,
known size, normal type and SHA-256 ID only. No filesystem access from
a sender-controlled name. No seek, resume, independent implementation
or live compatibility claim.

Exercised refusal, partial cancellation, crossed control and data,
exact approval, filename rejection, quota exhaustion, zero and maximum
size, short and full chunks, digest failure, duplicate final data,
sender receipt and cleanup. Only verified bytes reach a receiving host.
The host owns any subsequent save or playback operation.

Linux amd64 bootstrap `20270101T003937.982348Z` passed governance, vet,
tests, races, benchmark and CGO-free build and execution. Four additional
public package race runs, minimum Go checks, socket-denied suites and
consumer passed. 3,515/3,558 statements (98.79%). Same 43 prior misses.
Consumer 5,704,495 bytes, control 1,821,735 bytes.
