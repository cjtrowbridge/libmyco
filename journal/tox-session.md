# Isolated Tox cookie and crypto handshake

M09a and M09b partial. INT-002, INT-004, SEC-001, SEC-002 and MSG-001.
Implemented the ordered four-packet [net_crypto](https://toktok.ltd/spec)
subset. Verified matching session secrets and opposite nonce directions,
tamper rejection, replay, reflected ephemeral rejection, stale cookies,
block, lock, cancellation and stale handles. The compiled consumer also
exercises the public handshake calls. No encrypted data confirmation,
friend request, carrier, routing or unmodified peer has been demonstrated.

Independent Python PyNaCl crypto_box fixture uses private key byte ranges
0–31 and 32–63, nonce 0–23, owner field 96–127, 32 zero padding bytes
and echo 0–7. It matches the full 145-byte request. The two new pinned
modules have byte-identical BSD notices. Both modules verified. Linux
production imports x/sys/cpu and x/crypto box, secretbox, salsa, Poly1305,
Curve25519, BLAKE2b and internal alias support. No networking imports
from those dependencies. Isolated root module maintenance avoided scanning
reference material after a root-wide tidy attempted unrelated paths.

Linux amd64 bootstrap `20270101T003413.569142Z` passed governance,
vet, tests, races, benchmark and CGO-free build and execution. Four more
public package race runs, minimum Go tests, socket-denied suites and
consumer passed. 3,233/3,276 (98.69%), same 43 misses as contact policy.
Consumer 5,627,579 bytes, control 1,821,735 bytes.
