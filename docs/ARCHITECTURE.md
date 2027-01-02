# Architecture

**Owns** the system model, rationale, boundaries and proposed interactions.
Local implementations cover credential storage, onion identity, blocks and signed feeds. The remaining
design is prospective. No network extensions or final storage engine
has been selected.

The boxes below describe responsibilities. Start with functions in a single
process and separate them only where the behavior warrants it.

## Ownership

| Thing | Authority | What a copy or connection conveys |
| --- | --- | --- |
| Local profile and resource allowance | Device owner | A peer may request work within an existing grant |
| Publisher identity and feed updates | Publisher or explicitly authorized signer | Anyone with the right evidence can verify a version |
| Onion endpoint | Service operator | Reachability to a service, independent of authority over a feed |
| Subscription, retention and serving | Subscriber on each device | Holding an object need not disclose or advertise a subscription |
| Public copy | Device retaining that copy | A reader can preserve old bytes even after a retraction |
| Private contact or group | Participants under the agreed policy | A routing peer gains no membership or read access |
| Application view | Reader and chosen client | Ordering, accessibility, filtering and moderation can vary independently |

Keep a stable identity distinct from the current transport address, even if a
first prototype uses one device. Avoid collapsing publisher, personal, contact
and service keys into a universal identifier. Reuse can correlate activities.
Evaluate established signing and key storage formats, including Ed25519 where
required by the chosen profile. Decide backup, key separation, multi-device
authority, loss, rotation and revocation before promising portable identities.
The owner of a private key can be impersonated if it is compromised.

### Account model

Use the IPNS name as the candidate public address for a publishing account.
The signed record selects a public profile root. A display name is a label.
An IPFS Peer ID represents a participating installation or isolated peer,
an onion address locates a service and a Tox ID invites contact. No public
device identifier is required in the feed. Avoid advertising a common endpoint
across personas without explaining the link it creates.

`CreateIPFSIdentity` generates a separate installation Ed25519 key.
`IPFSPeerID` returns its authenticated inline Peer ID as a base36 CID.
Supply a host protection key to each operation. An internal
[libp2p TLS](https://github.com/libp2p/specs/blob/master/tls/tls.md)
trial pins both identities and requires TLS 1.3 with libp2p ALPN and a
single current self-signed Ed25519 certificate capped at 4 KiB after
parsing. A fresh certificate key has a device signature over the
domain-separated public key. No Web PKI, resumption or DNS. Each side
has ten seconds to authenticate. No application data on rejection.
The same proof runs over memory pipes and inside a joined block circuit.
Other certificate algorithms, native protocol negotiation and live peer
integration remain open.

M02 creates only an explicitly requested Ed25519 publishing identity.
Generate remaining keys lazily when their protocols land. Scope the IPFS
peer and Tor service to the installation and Tox identity to the account.
Sharing an onion endpoint can link accounts. A publishing export contains
no installation keys, chat history or future Tox identity.

Expose account enumeration and explicit per-account handles so a client can
offer a clear selector. Avoid a mutable global posting identity. Support many
stored accounts without an arbitrary count limit. Measure one versus hundreds
with only one active. A stored account need not be unlocked, advertised or
networked. Creating a publishing account need not start a chat service.

### Credential custody

The host handles authentication, keyrings, biometrics, PIN entry and
account selection. One installation unlock may cover many accounts.
Trust the unlocked host with loaded accounts. Independent keys cannot
isolate accounts from a compromised host.

M02 requires an existing private directory on Linux with procfs, advisory
locking, hard links and directory sync. The host supplies random 32-byte
keys, one local key that may protect many accounts and a separate recovery
key for each export. Never pass passwords or PIN bytes directly. Keep the
recovery key separately and available after device loss. The package
cannot assess key entropy or recover missing secrets.

| Implemented call on an open node | Result |
| --- | --- |
| `GenerateCredentials(ctx, local)` | Creates one publishing identity, persists it and unlocks it. Returns its public `AccountID`. |
| `Accounts()` | Lists public IDs from filenames. Treat them as unverified until load succeeds. |
| `LoadAccount(ctx, id, local)` | Authenticates and unlocks the expected account. Failure preserves prior sessions. |
| `LockAccount(id)` | Releases that signer. Closing releases all signers. Reopening unlocks none. |
| `ExportCredentials(id, recovery)` | Encrypts a portable copy of one unlocked signer. |
| `ImportCredentials(ctx, bundle, recovery, local)` | Checks the export, installs under local protection and returns the unlocked ID. Refuses existing names. Compare the ID with a trusted copy before use. |

The experimental v1 record contains a literal `myco/local/1` or
`myco/export/1` followed by the 32-byte public key. Both fields are
authenticated as additional data for Go's [AES-GCM with random nonce](https://pkg.go.dev/crypto/cipher#NewGCMWithRandomNonce).
The remaining bytes are the 12-byte nonce, encrypted 32-byte Ed25519 seed
and 16-byte tag. IDs and account counts are visible locally. The ID is
the raw public key. Use `AccountID.Name()` for the public IPNS address. Network validation remains pending.

The writer syncs an owner-only temporary record then links it under the
public ID without replacing files. Interrupted staging files are ignored.
If directory sync fails after linking, inspect the directory and attempt
verified loading before retrying. Missing or damaged records require
explicit recovery into a clean directory. No automatic repair, rotation,
revocation or rollback detection is available. Old exports retain authority.
Clearing active signer buffers cannot guarantee erasure of every memory copy.

A future opt-in chat attachment could let trusted friends retain encrypted
copies. Recovery must work outside the lost account's chat session.
Old copies and recipient consent remain open questions.

### Offline onion identity

`node.CreateOnionIdentity(ctx, local)` explicitly creates one v3 service
identity per installation. It returns the address and refuses replacement.
`node.OnionAddress(ctx, local)` authenticates the saved identity and
recomputes its address without starting Tor. Check continuity against a
trusted prior address. Loss of the record or protection key can mean loss
of the address. There is no onion backup or automatic repair.

The encrypted `myco-onion-v3` file uses the same storage rules as M02
with a separate `myco/onion/1` authenticated header and fresh Ed25519
key. The [Tor encoding](https://spec.torproject.org/rend-spec/encoding-onion-addresses.html)
combines the public key, two checksum bytes and version 3. The returned
name proves neither publication nor reachability. The package clears the
decrypted key after use. Publishing accounts remain locked unless loaded.

The internal service scheduler reserves two independent
[revision counters](https://spec.torproject.org/rend-spec/hsdesc-outer.html)
before preparing descriptor bytes. The first reservation upgrades the
onion record to `myco/onion/2`, preserving the same public identity. The
encrypted payload appends three big-endian uint64 values to the original
seed. They hold the earlier period number and the last reserved counter
for each consecutive period. Initialize each new period independently
with a random positive value up to 2^62. Advance an existing counter by
a random positive step up to 65,536, including when the later period
moves into the earlier slot. These choices avoid publishing a simple
count of service starts. No unlinkability claim follows.

Use the node lock and atomic replacement. Refuse earlier periods,
overflow, unrecognized versions and authentication failures. Failed
preparation may consume values. Never upload before durable reservation.
Read-only address lookup accepts both formats and leaves them unchanged.
Older versions reject the larger record. Restoring an entire old file
can still roll back revisions, including to a previously valid first
version. This design assumes one installation and one writer, with no
concurrent publication by cloned identities.

## Post-quantum migration

As of 2026-12-31, lattice-based cryptography is available in Go.
[ML-DSA](https://pkg.go.dev/crypto/mldsa) signs data and
[ML-KEM](https://pkg.go.dev/crypto/mlkem) establishes shared secrets.
The obstacle to a transparent upgrade is agreement on identities and wire
formats across independently maintained clients.

| Layer | Why existing clients cannot accept a direct substitution |
| --- | --- |
| [Tor v3](https://spec.torproject.org/rend-spec/encoding-onion-addresses.html) | The address encodes the service's 32-byte Ed25519 master public key. A different key scheme needs support from Tor clients and services. |
| [Go libp2p](https://github.com/libp2p/go-libp2p/blob/master/core/crypto/pb/crypto.proto) | The key format has no ML-DSA type. A custom type needs compatible peers to authenticate the new Peer ID. |
| [IPNS](https://specs.ipfs.tech/ipns/ipns-record/) | Names derive from public keys. Changing the key changes the name. Public validators must support Ed25519 and cannot be assumed to recognize ML-DSA records. IPFS content hashes are a separate concern. |
| [Tox](https://toktok.ltd/spec) | A Tox ID contains a 32-byte long-term public key. A new identity format or handshake requires compatible clients. |

One later experiment could retain native addresses and have a Myco account
key sign publication roots and authorized changes of address. Readers would
need an independently trusted initial key and a way to verify continuity
after rotation or recovery. A key supplied solely by the same untrusted
update cannot establish that trust. Ordinary RSS readers would gain no
such verification. A separate experiment could evaluate a reviewed hybrid
messaging protocol. Neither experiment upgrades Tor anonymity or the
underlying networks. No additional account key is required for M02.

## Developer experience

The public import is `github.com/cjtrowbridge/libmyco/myco`. M01 provides
`Open(ctx, Config)`, `Node.Done()` and `Node.Close()` on Linux. Setup checks
the caller's context and optionally claims an existing directory using an
advisory lock. The caller owns shutdown. No worker or socket starts.

The host grants execution time and OS permissions, passes policy and limits,
and requests shutdown. The node runs enabled protocol workers in process
for discovery, synchronization, verification, retention and delivery.
Transfers progress without UI refreshes. Respect cancellation and suspension,
report state on resume and stop when closed. No daemon is required.

The table sketches lifecycle and future protocol calls. Freeze future signatures only
after trying them in an external consumer.

| Illustrative call | Successful result should tell the caller |
| --- | --- |
| `myco.Open(ctx, config)` | Local state is available. Network readiness is observable independently. |
| `account.CreateFeed(ctx, metadata)` | Which persistent identity controls the feed and what ID to share |
| `feed.Publish(ctx, item)` | Which version was committed locally and whether announcement is still pending |
| `account.Follow(ctx, feedID)` | The subscription is durable, with coverage and serving policy inspectable |
| `account.Unfollow(ctx, feedID)` | Tracking stopped and remaining retention claims reported |
| `account.Pin(ctx, feedID)` and `account.Unpin(ctx, feedID)` | Manual retention added or released, actual coverage and limits |
| `account.SendMessage(ctx, contact, text)` | Which message was accepted and how to observe a later confirmation |
| `account.Call(ctx, contact, options)` | Whether this requested media profile is supported and whether the peer answered |
| `node.Events()` | Changes such as a verified update, incoming invitation or lost connection |
| `node.Close()` | Owned resources have been released and committed state survives reopening |

The first consumer should try a useful default configuration. Allow explicit
data location, resource limits and consent choices without making a developer
configure Tor circuits, a DHT or a codec. Avoid an arbitrary address dialer.
Model cancellation, timeouts, invalid identities, quota exhaustion, offline
status, unsupported features and verification failure so callers can act on
them without parsing prose.

`WatchPublications()` returns a shared signal for the next successful
publication commit, removal of a historical revision or shutdown. Call
it **before** inspecting the names the host tracks. On wakeup, check
`Done`, acquire a fresh signal and reread state. If another update lands
during the read, the new signal will already be closed. Multiple changes
can share one wakeup. A restarted consumer reads current state directly.
There is no replay queue. Slow consumers never hold up writers. The node
keeps at most one signal and allocates it on demand. Private messages and
receipts are delivered separately through their session methods.

Keep client rendering, capture devices,
recommendation, purchases and UI policy outside the core.

## Network boundary

Tor provides NAT traversal, transport and onion endpoint discovery. It may
also help participants reach services under censorship. IPNS/IPFS and Tox
retain their own discovery mechanisms. A read-only public connectivity test
can check transport before deployment. It grants no routing capability to
applications or remote peers.

A host starts a local node. It can open verified local state before network
readiness. When enabled, the embedded Tor component contacts required Tor
infrastructure and establishes v3 onion service connections. A known service
can be reached through rendezvous without configuring inbound port forwarding.
See the [Tor onion service overview](https://community.torproject.org/onion-services/overview/).

| Boundary | Design consequence |
| --- | --- |
| Application → peer | Accept typed peer, feed and content identifiers. Prefer authenticated onion endpoints. Only protocol code may select a permitted public TCP peer through Tor. Apply policy to every introduced destination, redirect and retry. |
| Tor → infrastructure | Inventory directory and relay connections separately. Restrict them to transport needs. Treat the absence of exit capability as an architectural review item. |
| Forwarding | Only bounded application operations intended for this network. Never run a Tor exit, general proxy or automatic public Tor relay. |
| Third-party integrations | Inspect defaults such as public discovery, gateways, DNS, address advertisement, UDP, update checks and socket creation. A SOCKS setting alone is insufficient evidence. |
| Host application | Independent network calls and rendering by the host lie outside library enforcement. For whole-process guarantees evaluate OS isolation and separate traffic observations. |

**Permanent restriction.** No local exit role, even with operator consent.
Inbound Tor streams terminate at approved local handlers. No request may
open an arbitrary outbound stream, directly or through another Tor circuit.
Never translate a remote participant's traffic into public Internet access.
A locally initiated, permitted protocol operation may use a third-party
exit under the rules below.

### Offline directory trust

Start with `directory.Authenticate` and independently configured uppercase
authority identity fingerprints. The offline profile binds each certificate
to its pin, verifies the identity signature and the signing key's cross
signature and excludes certificates outside their lifetime. It uses the
legacy signature format defined by the [authority certificate specification](https://spec.torproject.org/dir-spec/creating-key-certificates.html).
A missing certificate leaves its seat in the quorum denominator. Invalid
supplied certificates for pinned seats fail the batch. Each pin selects
one certificate per evaluation. The [isolated refresh](../journal/authority-refresh.md)
can retrieve certificates when the local caller supplies no certificate
map. Request the fixed [authority bundle](https://spec.torproject.org/dir-spec/general-use-http-urls.html)
at `/tor/keys/all` on a separate authenticated guard circuit. Accept up
to 32 framed records of at most 16 KiB each with a 512 KiB body limit
and at most 2,048 response cells. Reject duplicate identities. Retain
only records named in the preexisting roster. A fingerprint in the
response never creates a seat. Require full certificate validation and
the original majority before changing the checkpoint.

The lower-level `directory.Verify` checks the signature envelope of a
v3 microdescriptor consensus. The caller supplies an explicit clock,
a complete independently trusted authority roster and the previous
accepted checkpoint. Only tests supply those inputs today. Never build
the trust roster from the document under review.

The verifier hashes the exact bytes through the first signature keyword
and its following space, per [Tor consensus formats](https://spec.torproject.org/dir-spec/consensus-formats.html).
It uses the [Tor signature format](https://spec.torproject.org/dir-spec/netdoc.html)
with SHA-256 and Go's standard RSA verifier. SHA-1 identifies the DER
signing key in the header. Only a matching authorized key can contribute
a vote. A strict majority of all configured authorities must verify.
Duplicate identities or keys invalidate the configuration. Duplicate
votes, unsupported algorithms and unknown signers add no credit.

The validity interval includes its start and excludes its end. Passing
the freshness deadline calls for a refresh while the document remains
live. Reject older epochs and different signed bytes for the same epoch.
Reordered signatures alone do not change a checkpoint. The caller must
retain the previous accepted state on failure and enforce its expiry.

This narrow profile bounds input to 8 MiB, body lines to 16 KiB and
signatures and authorities to 32 each. It accepts LF framing and 2048
to 4096 bit RSA signing keys with exponent 65537. Those are local limits.
The envelope check returns the digest and times. Only after it passes,
`Authenticate` extracts up to 20,000 sorted IPv4 relay references from the
same document. Each pairs an identity, OR endpoint and advertised flags
with the [microdescriptor digest](https://spec.torproject.org/dir-spec/computing-consensus.html).
`Relay.Matches` checks exact bytes up to 64 KiB. Parsed addresses have
no dialing authority.

`Snapshot.Keys` checks the time, index, descriptor digest and signed
method (33–38). The [microdescriptor profile](https://spec.torproject.org/dir-spec/computing-microdescriptors.html)
requires unpadded, nonzero 32-byte ntor and Ed25519 fields. Exclude
`NoEdConsensus` entries. Verify optional RSA identity digests, retain
sorted family identifiers and derive two IPv4 client port hints. Discard
obsolete TAP material and IPv6 port summaries after structural checks. Cap families at 512 entries of 256
bytes each, identity types at 16 and lines at 16 KiB. This local subset
can reject other valid descriptors. Identity possession still requires
the link and circuit handshakes. `GuardFlags` checks the preliminary
[guard criteria](https://spec.torproject.org/guard-spec/algorithm.html).
`InitialGuards` draws up to 20 distinct eligible identities without
replacement, using `crypto/rand` and [Tor's guard weights](https://spec.torproject.org/guard-spec/guard-selection/index.html).
Multiply signed bandwidth by Wgg for a guard or Wgd for a dual-role
relay. BadExit excludes the remote exit role. MiddleOnly is ineligible.
Only the default scale of 10,000 is supported. `Listed` resolves a
previous sample in order. Missing members stay in the sample and an
empty result fails closed. Use this initial sampling step only on first
use. Never redraw because of an outage. This subset uses the default
[minimum sample](https://spec.torproject.org/guard-spec/appendices.html)
and preserves the draw order. In the isolated serial circuit builder,
`NewPrimaries` takes the first three identities. Select the first listed
member whose retry time has arrived. Keep unavailable slots reserved.
An unsuccessful link or first hop proof starts the
[primary retry schedule](https://spec.torproject.org/guard-spec/appendices.html).
A [refused primary stream](../journal/guard-open.md) or connection
timeout also starts this timer before any TLS traffic. Count an elapsed
15-second stream budget only while the directory and caller remain
active. Do not penalize a primary for failure of the pinned directory
seed or for an immediate local resource error. Close partial or late
streams. Return a fixed link failure or the caller's cancellation status
without embedding the endpoint from a stream source error.
A successful first hop resets the timer even when an extension fails. Cancellation
does not mark a guard unreachable. These in-memory timers implement part of
[Tor guard selection](https://spec.torproject.org/guard-spec/algorithm.html).
With no usable primary, wait. Nonprimary fallback, confirmation, retirement,
network-specific parameters and coordination of parallel builds remain open.

`InitializeTorDirectory` takes the installation's dedicated random 32-byte
key and a `TorDirectory` with independently provisioned authority pins.
`RefreshTorDirectory` requires the same key and roster even after restart.
The private checkpoint binds the sorted roster as authenticated data and
encrypts the signed digest, valid-after time and ordered sample. Refresh checks
the new consensus against that checkpoint before atomic replacement. Only
authenticated times are returned. A missing file requires explicit initialization.
Replacing the entire directory with an old copy can still roll back local state.
After a durable checkpoint, the node installs the immutable verified relay
snapshot and the primary subset of the saved sample. Retain at most one
current snapshot and allow one build at a time. A retiring build can
temporarily retain its previous snapshot. A changed snapshot interrupts
all owned links. Refreshing identical authenticated data preserves them.
Retain retry history for unchanged primaries and ignore late outcomes
from retired work.

The circuit owner takes at most 16 dedicated links, including pending
handshakes. The first attached stream arms a shared expiry timer. At
expiry, on suspension or at shutdown, close the underlying links without
waiting for a circuit lock. A delayed timer cannot retire a replacement
snapshot. Consumers of a circuit must still close it to clear local keys.
While the [stream source](../journal/pending-streams.md) is still waiting,
reserve the serial build slot and require the current primary. Bound
the wait by the caller, 15 seconds and directory expiry. Retirement
cancels the wait. Close a connection returned after cancellation.
The private source must honor its context and must not tie an acquired
connection's lifetime to the short wait context. The next build rechecks
the epoch before using it. Cold cache sources receive no guard index.

Only internal tests attach streams. The tagged connectivity check can
attach a verified guard connection. No public API exposes a dialer.

The [cold start](../journal/cold-directory.md) requires a
separately provisioned relay with its IPv4 OR endpoint, Ed25519 identity
and ntor key, plus an independent authority roster. Allow a single
one-minute attempt with two dedicated streams to that fixed relay.
Authenticate the link and first hop on each before requesting the
consensus and certificate bundle. The seed cannot supply authority pins
or replace a live primary. A returning installation must authenticate its
checkpoint before opening a stream. A failed attempt creates no trusted
directory. Suspension, a competing directory install or close cancels
the work. No node lock is held through network I/O. Provisioning these
initial trust inputs remains a deployment question. The [public seed trial](../journal/seed-verification.md)
obtains the endpoint and keys from a separately authenticated snapshot.
Its offline external host verifies the downloaded documents again across
restart using the public directory API.

The [isolated refresh](../journal/guard-consensus.md) starts from an
already trusted epoch and independently pinned authorities. Authenticate
the saved checkpoint and roster before requesting a stream. Request
only the [current microdescriptor consensus](https://spec.torproject.org/dir-spec/general-use-http-urls.html)
via BEGIN_DIR at the current guard. Cap the uncompressed body at 8 MiB,
headers at 2 KiB and response including END at 20,000 cells. Use the
[legacy flow windows](https://spec.torproject.org/tor-spec/flow-control.html).
Acknowledge every 50 DATA cells at stream level and every 100 at circuit
level with a version 1 rolling digest. Allow 30 seconds overall with a
15-second transfer deadline. Network work holds no node lock. Recheck
the epoch before applying the same signed update and durable checkpoint
procedure as an offline refresh. Rejection preserves the trusted state.
This does not bootstrap an expired directory.

The private [scheduled refresh](../journal/scheduled-directory.md) shares
one node reservation with cold startup. Arm one timer for the signed
freshness deadline. If already due, start immediately while the directory
is still valid. Only then ask for the local snapshot-bound stream source
and a disposable checkpoint key. Check the original pins and encrypted
checkpoint before a guard request. Fetch the consensus and certificates
within one minute including local callbacks, bounded by the directory
expiry and caller deadline. Clear the key on return. A replacement,
suspension or shutdown cancels this job. Reinstalling the same verified
snapshot leaves its timer intact. The owner must honor cancellation in
local callbacks. Return after one attempt even for an unchanged response
or a busy guard. A retry needs a separate local decision.

For a [cold descriptor cache](../journal/cold-descriptors.md), use the
independently provisioned directory seed after consensus authentication.
Request all eligible descriptors in signed order, including the selected
guard without identifying it separately. Each page uses the installed
epoch's link budget and a dedicated first hop with the seed's own keys.
Never switch to a primary as a fallback on this path. Discard the worker
after completion. Measure end-to-end startup with real provisioning
before deployment.

The [descriptor worker](../journal/guard-descriptors.md) starts
with a verified consensus and separately provisioned primary descriptor.
Validate cached entries against the current consensus. Gather remaining
eligible hashes in signed relay order and request at most 128 per step
from the primary's directory via BEGIN_DIR. Use the fixed
[uncompressed microdescriptor path](https://spec.torproject.org/dir-spec/general-use-http-urls.html)
with unpadded base64 digests. A full GET occupies 12 relay data cells.
Cap the reply at 600 cells including closure, 2 KiB of headers and the
smaller of 256 KiB or the remaining 16 MiB raw cache budget. Apply the
same stream and circuit flow windows used for consensus retrieval. Verify exact bytes and parse the whole page before committing
any entry. Expose the cache only when complete. A failed step starts no
retry. This experimental subset can reject valid large pages.

A [live guard page](../journal/directory-pages.md) matched a separately
verified cache. Full document semantics, guard maintenance, independent
initial provisioning and end-to-end cold startup remain open. Never
use an envelope check alone to select a relay or start a circuit.

### Offline link authentication

The internal channel accepts an already supplied connection, relay IPv4
address and independently trusted Ed25519 identity. Tests use `net.Pipe`
or paired anonymous pipes to a disposable child behind the same socket
filter. The child has no production role. No directory address can open a stream. The current subset uses TLS
1.3 without resumption and advertises link version 4. Per the
[Tor link handshake](https://spec.torproject.org/tor-spec/negotiating-channels.html),
Web PKI hostname checks are replaced by in-protocol authentication. Send
only VERSIONS before checking [binary certificates](https://spec.torproject.org/cert-spec).
Verify the pinned identity's certificate for its signing key and the
signing key's certificate for the SHA-256 digest of this TLS leaf. Require
the appropriate embedded signer, extension semantics and unexpired dates.
No RSA identity claim follows. Clients supply no identity, address list
or clock. Ignore advertised addresses as routing inputs.

Bound the handshake to 15 seconds, 64 KiB of inbound Tor cells,
16 KiB per variable cell and 32 cells after version negotiation.
Cancellation and failure close the supplied connection. The caller owns
a successful stream. There is no production TLS fingerprint evaluation,
relay interoperation or public traffic in this test.

`Link.Create` owns one dedicated authenticated link and sends a single
[CREATE2 using ntor-v3](https://spec.torproject.org/tor-spec/create-created-cells.html).
The expected identity comes from the link. The caller must bind the
advertised X25519 key to the same relay and check Relay protocol 4
support before integration. Use the
[circuit verification string](https://tpo.pages.torproject.net/core/doc/rust/src/tor_proto/crypto/handshake/ntor_v3.rs.html)
and zero extensions in each direction. This strict profile rejects other
responses. Use Go X25519, SHA-3, SHAKE and AES-CTR. Require a matching
circuit number and server proof before retaining the first 92 bytes of
[circuit key material](https://spec.torproject.org/tor-spec/setting-circuit-keys.html).
Close on cancellation or failure within the 15-second exchange deadline.
No application streams, forwarding, production protocol review or live
circuit is implied.

### Offline path validation

`Snapshot.StablePath` checks three proposed IPv4 relays with signed
descriptor digests and a listed first guard. Require Fast and Stable,
Link 4, LinkAuth 3 and Relay 4. Reject repeated identities, ntor keys,
shared /16 ranges, declared relatives, common family IDs and MiddleOnly
endpoints. This conservative subset of [Tor path constraints](https://spec.torproject.org/path-spec/path-selection-constraints.html)
also excludes unilateral family declarations. For a fixed endpoint such as a selected HSDir,
`Primaries.Build` uses `Snapshot.PathTo` to choose the middle. Require
all four [middle position weights](https://spec.torproject.org/dir-spec/consensus-formats.html)
and multiply bandwidth by Wmm, Wmg, Wme or Wmd according to the Guard
and usable Exit flags. Sample cached candidates without replacement.
Reject an invalid path and try up to 32 candidates without changing
either endpoint. A sparse cache biases selection. Complete directory
acquisition and network-specific parameters remain open.

`channel.Build` checks expiry, authenticates the first hop and uses two
[EXTEND2 exchanges](https://spec.torproject.org/tor-spec/create-created-cells.html)
over the supplied stream. Apply directional AES-CTR layers with the
[specified relay digest](https://spec.torproject.org/tor-spec/relay-cells.html)
including padding. Require the expected final-hop reply and fresh
ntor-v3 authentication before adding a layer. Retire the whole link
on unexpected cells, timeouts, cancellation or failed proof. Recheck
expiry before returning. Tests model all hops on one stream. There is no
multiplexing, application traffic or onward connection from the client.

### Descriptor periods

The internal service profile takes an explicit trusted period number and
the default 1,440-minute interval. Derive the [blinded identity](https://spec.torproject.org/rend-spec/keyblinding-scheme.html)
and [subcredential](https://spec.torproject.org/rend-spec/deriving-keys.html)
from the public onion identity. Reject noncanonical and small-order
identities. A separate descriptor signing key receives a short type 8
certificate from the blinded signer with an embedded period public key.
Expiration rounds down to a UTC hour. Verify using Go's Ed25519 package.
No arbitrary blinded signing operation is exposed. Independent review is still required.

`Snapshot.Periods` uses the authenticated valid-after time to select
[overlapping periods](https://spec.torproject.org/rend-spec/deriving-keys.html)
for the default hourly voting profile. The client uses yesterday's period
and previous shared randomness until noon UTC, then today's period and
current randomness. Services prepare both. Require both signed
[shared random values](https://spec.torproject.org/dir-spec/consensus-formats.html)
and default [placement parameters](https://spec.torproject.org/param-spec.html).
`Snapshot.Directories` needs all flagged HSDir microdescriptors, up to
16 MiB total, with version 2 support and unique Ed25519 identities.
It returns two disjoint sets of three fetch or four upload indices.
A missing descriptor blocks placement. No partial ring, disaster mode,
scheduling or network request is implemented by the directory package.

### Signed service descriptors

`Service.Descriptor` emits a [version 3 wrapper](https://spec.torproject.org/rend-spec/hsdesc-outer.html)
with a fresh signing key, a three-hour advertised lifetime and a caller-owned
64-bit revision. Use the period certificate and both
[descriptor encryption layers](https://spec.torproject.org/rend-spec/hsdesc-encrypt.html)
with independent salts. The public-service subset uses no authorization
cookie, 16 dummy entries and one 10,000-byte padded outer plaintext.
The uploader advertises one IPv4 introduction and checks it against
its own registered relay. On receipt allow a larger authenticated envelope
within the descriptor limit and an omitted final PEM newline in its plaintext.
Try up to 20 introduction entries starting at a random offset. Skip entries
outside the supported IPv4 format. Require every check below for the chosen entry. The client requires a trusted period and the
same authenticated snapshot digest used for replica selection. After
authenticating and decrypting the service descriptor, `Fetch` extracts
the legacy relay identity from its [link specifiers](https://spec.torproject.org/tor-spec/create-created-cells.html).
Resolve it against the signed snapshot and verified microdescriptor.
Require a stable eligible HSIntro 4 relay. Reconstruct and compare the
entire prefix including address, port, both identities and ntor key before
releasing the offer, snapshot index and revision. Use the index only in
the same snapshot after checking path constraints.
`ReadDescriptor` checks the 50,000-byte ceiling, exact supported layout,
certificate signatures and expiry, increasing revision, both tags and the
certified equivalents of the advertised introduction keys. A stale or
unsupported format yields no offer. Tests upload and fetch the descriptor through a simulated
directory using two dedicated three-hop circuits. Use empty
[BEGIN_DIR](https://spec.torproject.org/tor-spec/opening-streams.html)
and fixed [v3 requests](https://spec.torproject.org/rend-spec/deriving-keys.html).
Require HSDir and version 2 support at path construction. Allow 15 seconds,
20 KiB per upload, 50,000 bytes per descriptor reply, 2 KiB of response
headers and up to 119 data cells followed by normal stream closure. Reject
redirects, transfer coding, repeated content coding and any encoding other
than identity. Other application reply limits remain unchanged.
Only a verified introduction leaves the reader. `FetchTarget` selects one of the six
candidates uniformly using OS randomness. `UploadTargets` prepares all
eight for one active period. Check direction, time, both relay identities,
endpoint and circuit key before and after transfer. The in-memory trial
uses one shared target of those sets. The separate [overlap trial](../journal/descriptor-publication.md)
uses two registered introduction circuits with distinct relay identities.
The current circuit owner prepares one immutable descriptor for each
[overlapping period](https://spec.torproject.org/rend-spec/deriving-keys.html)
using separate revision counters. Every upload needs a fresh owned path.
Attempt all eight placements per period, then retry each unacknowledged
placement once within a five-minute batch deadline. No directory response
can redirect a retry. After 16 successes, return a renewal time 60 to
120 minutes later. A missing receipt leaves that upload uncertain.
Descriptor publication can already have occurred on a subset of hosts.
Keep the corresponding introductions available for those clients.

The node's [restart trial](../journal/service-restart.md) uses its
protected identity, saved guard, refreshed signed directory and actual
circuit owner to post both periods. Simulated directories see the same
bytes at each replica in a period. A failed preparation consumes its
counters before the next successful batch.

The [isolated service worker](../journal/service-worker.md) checks the local
credential before opening a stream. It draws two HSIntro 4 relays without
replacement by signed bandwidth, with up to 32 draws. Apply the family,
identity, key and /16 exclusions across both introductions and the guard.
This is an experimental selection policy. Each path still needs a weighted
middle and full verification. Only the primary guard index reaches the
private stream source. Neither the caller nor a remote relay supplies an
upload destination. A failed start closes both registrations. After
preparation the owner must retain the batch across interrupted dispatch
and explicitly close it on retirement.

The [renewal worker](../journal/renewal.md) holds one slot per node
for the active directory. Its private local source transfers a fresh,
disposable credential buffer at startup and on scheduled renewal. Clear
that buffer after preparation, including on error, before any upload.
Cancellation reaches a pending credential request. An unchanged signed
snapshot preserves the worker. A replacement cancels it, as do suspension,
shutdown and expiry. A host must honor cancellation while obtaining keys.

The private [document supervisor](../journal/service-rollover.md) can
keep the service slot across a verified directory replacement. Finish
cleanup before requesting the next local cache and guard source. Bind
the source to the new signed digest because relay indices belong to a
single snapshot. Recheck every eligible descriptor locally before asking
for another disposable key. Stop on missing data, cancellation or error
within one directory. Suspension revokes the entire invocation even if
the host resumes before old work unwinds. Other service roles require a
fresh local start. This path neither selects a network destination from
an incoming request nor fetches a missing cache automatically.

After any dispatch attempt, keep both introductions for uncertain readers
while service is healthy. A dispatch failure cannot schedule a new unlock.
Within one directory only an acknowledged batch reaching its local
deadline permits another generation. Close the old slots before signing again. Overlap across
rotations, independent compatibility and live operation remain open.

### Isolated onion service setup

For terminal relays advertising [HSIntro 4 or HSRend 2](https://spec.torproject.org/tor-spec/subprotocol-versioning.html),
use a separate dedicated circuit for each role. `Register` uses a fresh
Ed25519 key and the last-hop nonce to authenticate
[ESTABLISH_INTRO](https://spec.torproject.org/rend-spec/introduction-protocol.html).
Release the public introduction key only after checking the acknowledgement.
`Reserve` returns a fresh private 20-byte cookie after
[ESTABLISH_RENDEZVOUS](https://spec.torproject.org/rend-spec/rendezvous-protocol.html)
succeeds on a client circuit. Both reject role reuse. Neither publishes a
descriptor nor completes a meeting.

The rendezvous trial uses the verified descriptor offer and an
independently supplied rendezvous hop. `Introduce` creates a 490-byte request using a fresh
client ephemeral. `Service.Accept` authenticates before parsing the
encrypted fields and requires exact agreement with the approved IPv4
relay, both identity fields and onion key. No remote hint creates a
connection. This subset takes zero extensions, zero padding bytes by
value and 246–490 bytes in total. Remember at most 1,024 accepted client
ephemerals per introduction key in memory. At capacity retire the key
and publish a new offer before continuing. Automatic rotation is pending.
`Meeting.Finish` consumes the client state on every attempt. Only a
matching [rendezvous proof](https://spec.torproject.org/rend-spec/rendezvous-protocol.html)
releases 128 bytes for the virtual circuit hop. No stream is established
by this transcript alone.

Beyond the two directory circuits, four separate three-hop circuits establish the meeting. A registered
service receives the client's opaque introduction. A client reservation
binds one request to its own circuit and cookie. Delivery consumes a fresh
introduction circuit, including on rejection. For [service matching](../journal/service-match.md), the service starts
with a dedicated, authenticated guard circuit and no terminal. It checks
the request MAC before consulting its own directory for the rendezvous
fingerprint. Require a current HSRend endpoint distinct from both service
introductions. Validate the path, all link specifiers and the onion key
before extending through the selected middle and signed endpoint. Use
that circuit once for the rendezvous proof and virtual layer. The handler
cannot open a local stream or choose a new guard. Client
acceptance requires the matching one-use meeting state and service proof.
The extra layer uses opposite send and receive directions on each side.
No incoming message selects a local connection or egress destination.

### Document worker

The [isolated worker](../journal/document-worker.md) accepts both
descriptor periods after an upload attempt, including uncertain delivery.
Prepare one dedicated first hop per registration, then serve at most
one request per slot concurrently. An idle INTRODUCE2 read may wait
until the signed directory expires. Active control exchanges retain
their 15-second limit. A spent or rejected request cannot request a
replacement. Only a local 15-second maintenance tick can replenish a
vacant slot. No periodic traffic is needed while both are occupied.
The worker keeps no long-term signing key. Stop at the earlier of the
renewal deadline and directory expiry, on lost registrations, caller
cancellation, suspension or shutdown. Cancel and join outstanding work.
The renewal worker closes the batch and checks its local deadline.
No incoming request authorizes a new generation.

### Restricted service stream

The offline test uses [onion stream framing](https://spec.torproject.org/rend-spec/managing-streams.html).
`ServeFeed` consumes a joined service circuit once. Require a nonzero
stream ID and exactly an empty destination with virtual port 80 and no
flags. Only an approved local XML lookup may run. Never create an outbound
connection. Restrict requests to a single HTTP/1 GET, at most 8 KiB and
20 request cells, and responses to 20 KiB of XML. The parser uses a
restricted [HTTP/1 grammar](https://www.rfc-editor.org/rfc/rfc9112.html).
Accept an exact local path and HTTP/1.0 or HTTP/1.1 with CRLF lines.
Require one Host field for 1.1, optional for 1.0. Accept ASCII names
with an optional port 80 and discard them without resolution. Reject
folded fields, upgrades, trailers, expectations, transfer coding and
any content length except a single zero. Only the path reaches lookup.
These limits apply to the first request and the service never processes
a second request on that circuit. Retire the circuit
after the response or on any failure, with a 15-second deadline.
Invalid HTTP and unavailable or oversized publications receive an empty
404, including malformed Host fields for which general HTTP servers use 400.
Invalid stream setup or framing closes the circuit. This test profile
stays below stream flow-control thresholds. It does not cover larger feeds,
real Tor routing or concurrent requests.

### Route selection

1. Require Tor readiness for every protocol. Use onion services for Myco
   endpoints. Traffic between onion endpoints needs no exit. Tor entry
   guards and directory connections belong to the transport.
2. When no suitable onion route exists for a public protocol operation,
   allow the local client to use another operator's Tor exit for a validated
   public IPFS/IPNS peer or Tox TCP bootstrap or relay endpoint. Resolve
   approved hostnames through Tor. Enforce protocol, destination and identity
   checks on every referral. Never silently replace a pinned onion endpoint.
3. Reject direct dialing, local DNS, arbitrary URLs, gateways and requests
   to dial on another user's behalf. An exit policy may block the port.
   Ordinary Tor SOCKS cannot carry UDP or QUIC. Report unsupported routes
   or failed connections and preserve offline reads.

The isolated client plan is fixed to an authenticated peer key and
protocol. A configured onion requires its verified period subcredential.
Matching against the completed rendezvous takes priority and discards any
public destination. A failed attempt cannot select a different identity.
The narrow trial allows two attempts over 30 seconds, at most one success.

Without an onion, explicit local permission and a pinned public IPv4
address are required. Exclude [special-use addresses](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml).
An optional canonical DNS name is bound to that address. Only the remote
Tor exit may resolve it. A signed terminal relay must have Exit without
BadExit and an IPv4 [microdescriptor port summary](https://spec.torproject.org/dir-spec/computing-microdescriptors.html)
including TCP 4001 for IPFS or 33445 for Tox. These conservative client
restrictions are experimental. Port summaries estimate eligibility.
They cannot guarantee that a third-party relay will accept a destination.
No public destination is derived from an inbound operation.

An isolated compatibility attempt uses a dedicated three-hop circuit.
When a name is provisioned, request [remote resolution](https://spec.torproject.org/tor-spec/remote-hostname-lookup.html)
on stream 3 and require exactly one answer matching the pinned IPv4
address. Only then request the numeric address on stream 1 using
[Tor stream setup](https://spec.torproject.org/tor-spec/opening-streams.html).
Require the full eight-byte IPv4 CONNECTED reply with a matching address
before sending protocol bytes. This rejects some legal Tor replies.
Authenticate the pinned IPFS device or Tox relay independently of the
address. No redirects or automatic retries. The initiating client can
retry on a fresh circuit with the same plan. Service circuits cannot
run the compatibility client.

Using an exit can expose destinations and unprotected data to its operator.
Public peers may correlate identifiers, lookups and timing. Keep peer
authentication and end-to-end protection independent of Tor. Never announce
local pins, subscriptions or identities to a public swarm merely because
a route exists. No configuration may enable exit operation.

Prefer a narrow implementation that cannot express a forbidden route. A
runtime switch to disable a broader default leaves more paths to inspect.
If no pure-Go approach meets the constraints, record a blocker. A test
reference using a conventional daemon cannot establish the shipping profile.

### Threats and limits

Assume peers may be unavailable, dishonest or able to coordinate. Treat
addresses, record times, sizes, ordering, attachments and claimed roles as
untrusted. Check authority, format and cost before accepting effects. Bound
decoding and outstanding operations. Keep an existing verified version when an
update fails. Private conversations require end-to-end protection independent
of the route. Use established protocols with independent review.

An observer can infer activity from timing, object requests and availability.
Serving a rare object can suggest readership. A peer may keep what it received.
Tor cannot make a compromised endpoint trustworthy. Signing cannot guarantee
truth, safety, global freshness or continuous availability. Document these
limits before asking people to publish or share.

## Protocol independence

Integrate at the Go API. Preserve each protocol's discovery, bootstrap peers,
routing state, identity, connections, retries and compatibility rules.
IPFS/IPNS finds providers and signed records. Tox locates contacts and
manages messaging sessions and relays. Do not merge DHTs, translate one
routing table into the other or require a common discovery server.

A reader can follow a feed without creating a Tox identity. A chat client
can accept a Tox ID directly with no IPNS name or IPFS store. A combined
client may offer a Tox ID from an authenticated profile as an optional
invitation. Publishing it links those identities publicly. Require consent,
show changes and preserve the existing contact binding until confirmed.
A stale profile cannot silently redirect private traffic. Contact metadata
does not make a Tox ID a Tor destination.

Start only the selected capabilities. One Tor runtime is a candidate if
measurements show a benefit and isolation checks pass. Keep per-protocol
connection isolation, accounting, error handling and shutdown independent.
A Tor outage may disconnect both. A failed Tox bootstrap must leave
publishing functional and vice versa. Distinguish a shared infrastructure
failure from a protocol failure in diagnostics.

No REST endpoint or onion service per account is implied. An outbound
client needs reachable peers or relays. A participant accepting a new
connection can expose a protocol listener directly as an onion service.
Treat hosting and outbound access as separate capabilities.

## Discovery

Separate three questions.

1. **Introduction.** How does an empty node meet its first willing peer?
   Begin with an explicit invitation to a known service. A fresh isolated
   participant needs some information from outside its own empty store.
2. **Authority.** How does a reader know which publisher was intended? Start
   with a trusted feed ID acquired independently of the suggested provider.
   Authenticate the record against that ID.
3. **Location.** Which reachable peers can supply the signed record and blocks
   now? A content ID says what to check. It provides no live route by itself.

Evaluate native IPFS provider routing over permitted onion connections
first. Document any gaps before proposing a change to that protocol. Initial invitations are
useful for tests. A hard-coded address for a replica invalidates the independent
lookup demonstration. Evaluate lookup success, effect of stale hints, retries,
query disclosure, bytes, churn and concentration of trust before choosing.
Check whether all providers can disappear without leaving an endless search.
An honest client may have only a last-known valid version under partition.

### Terminal routing simulation

Use a narrow [IPFS Kademlia](https://specs.ipfs.tech/routing/kad-dht/)
message subset on isolated data. `Advertise` explicitly links the
currently approved unexpired record to this installation’s Peer ID and
onion service. Only use it with separate consent to disclose that link.
`RememberProvider` requires the independently authenticated sender ID.
Accept only that device's ADD_PROVIDER for the signed root multihash,
with one [onion3 multiaddress](https://github.com/multiformats/multiaddr/blob/master/protocols.csv)
and virtual port 4001. Use a 20 KiB frame ceiling, 20 listings per
name, 64 total in memory and at most 30 minutes or the signed expiry.
Reject conflicting active sequences, stale offers and device address
changes. A terminal cache can forget prior epochs on withdrawal, expiry
or shutdown. Always apply durable reader rollback checks on import.

`ValueRequest` asks for the [IPNS binary key](https://specs.ipfs.tech/ipns/ipns-record/).
`RoutingReply` answers GET_VALUE and GET_PROVIDERS only from these listings.
`ReadValue` verifies the original signed bytes. `ProviderRequest` and
`ReadProviders` operate on the root multihash. Treat answers as untrusted
until verifying the device, root block, `FeedBlock` leaf and full publication.
`ForgetProvider` clears a local listing. Revocation at a source stops serving
immediately while other nodes may retain prior responses.

In the isolated channel trial, one query traverses each fresh
mutually authenticated Kademlia stream. Accept only a 49-byte IPNS
GET_VALUE or 39-byte GET_PROVIDERS frame with the supported key
prefix. Reject unrelated operations before consulting the local cache.
A successful connection authenticates a routing peer. Still verify
the publisher signature and separately authenticate the advertised
device when fetching a replica. No referral can trigger a dial.

The [scheduled routing trial](../journal/scheduled-routing.md) uses a
separately authorized Kademlia worker. It exposes only the local routing
cache to its approved device. Both HTTP and Bitswap are unavailable in
this profile. A query cannot trigger upstream work. The lookup's private
transport checks a freshly approved destination against its pending
device and onion. Use the original signed directory and the earliest
of the lookup, contact and approval deadlines. Consume one visit per
pending step. If a transport error occurs, explicitly advance with
`Next` and a missing response or abandon the lookup. Even a valid
reply can only return a new pending step or an untrusted provider list.
A host must separately approve each visit and content transfer.

### Isolated provider admission

The [authenticated advertisement](../journal/authenticated-advertisements.md)
uses two [Kademlia messages](https://specs.ipfs.tech/routing/kad-dht/)
in one dedicated transaction. This pairing and its exact encoding are a
limited Myco experiment. No compatibility with a public cache is assumed.
The owner approves a specific sending device and publisher name before
starting a separate admission service. This role refuses XML, block and
lookup requests. Do not enable it on the read-only router.

The provider approves the cache onion and device locally. Recheck the
sharing grant and original signed bytes after device authentication.
Send one ADD_PROVIDER containing a single onion3 address, then a PUT_VALUE
with identical outer and inner name keys and the original signed record.
Require the negotiated sender ID, name, signature, unexpired record and
root to agree before storing either. Apply the existing provider limits.
Echo only the verified PUT_VALUE. A lost or mismatched echo leaves delivery
uncertain. No callback can ask the sender to contact another destination.
Stopping admission preserves approved listings until expiry, withdrawal,
suspension or shutdown. A separately authorized reader may subsequently
query the cache.

### Bounded native IPFS lookup

`SetRoutingPeers` replaces the routing node's explicitly public native
introductions. These are independent of HTTP hints, Tox, subscribers
and providers. On a cache miss, respond only to the two supported key
shapes. Return up to 20 unexpired IPFS onion peers on virtual port 4001
as [Kademlia closer peers](https://specs.ipfs.tech/routing/kad-dht/).
Order by XOR distance between SHA-256 of the binary Peer ID and SHA-256
of the requested key. A referral can help locate another router but
cannot authorize publication, contact, public TCP use or an address change.

Use `Node.DirectoryLookup` for a lookup tied to the authenticated
directory. Provide a trusted publisher name and up to 32 independent
introductions. The node retains the signed consensus digest and time
bounds after successful checkpoint acceptance. It checks them on
every step. Refreshing the identical snapshot preserves ongoing work.
A changed snapshot, suspension, expiry or shutdown prevents further
steps. After restart or resume, call `RefreshTorDirectory` before
starting a fresh lookup. Loading offline data during suspension cannot
reactivate this state.

The standalone `StartLookup` packet helper accepts the same inputs
without node lifecycle checks. Reserve it for isolated packet processing. Call `Next` with a zero provider and nil reply, then match
each pending onion and device identity through the authenticated transport.
Pass the selected endpoint and reply, or nil bytes after failure. This is
an isolated packet API. It never opens a socket. No private key is
required to validate the result. Each request discloses the lookup key
to the queried router. Never forward a request on someone else's behalf.

Stop after a minute. Query at most 20 distinct peers serially per phase
from a shared maximum of 64 candidates. Ignore malformed replies and
repeated contacts. Keep the highest valid signed revision observed,
stop on observed same-sequence conflicts and ask for providers of that
root. Return up to 20 hints with the signed record. A nil request means
the lookup finished. Verify fetched blocks and import through the normal
rollback checks. Neither availability nor global freshness follows.
The consumer simulates authenticated delivery and an updated publication
after starter withdrawal. It does not prove independent operators,
live joins, automatic routing-table growth, quorum or sustained operation.

## Active participation

For directory-backed nodes, `Participation` returns suspension state,
unexpired counts of public introductions, routing referrals and provider
listings, and the number of account grants. This is local policy. It
cannot establish reachability. The initial offline state is unsuspended.

`SetSuspended(ctx, true)` serializes with node operations. It retires
Tox sessions, drops the three temporary lists and rejects new sessions,
public reads, routing replies, new listings and mailbox service. It leaves
credentials, local packet preparation, the unlocked identity's DHT key,
consent, unexpired stored mail and verified local reads available. Local
withdrawal, revocation and mailbox discard remain possible. Resume with
`false` and revalidate introductions, routes and sessions. It neither
starts networking nor resurrects prior sessions. The host must discard
pending packets and cancel work outside the node. Node-bound lookup handles become unusable. Previously
returned bytes are outside the node's control.

While a networked app is open and connected, every node automatically helps
with discovery, bootstrap introductions and supported Myco forwarding for
each active protocol. No volunteer setting is required. Use reachable onion
listeners for inbound work and existing sessions where possible otherwise.
A node may help through a session without being a usable bootstrap address.
Keep native discovery independent of the HTTP interface.

Bound concurrent sessions, bytes, CPU, storage, battery use and retries.
Shed load at capacity. On suspension or loss of Tor pause network work and
revalidate routes on resume. Close listeners, cancel workers and release
sessions on shutdown. Preserve identity, retained contacts and pins. No
background daemon is required. A headless node participates while running.
Following can pin public content within budget. Serving those copies still
requires permission. Forward only validated in-protocol traffic between
Myco participants. Never offer an Internet uplink to other users.

Start with the smallest useful set of independent v3 introductions. Allow
bundled starter contacts, operator-supplied addresses, invitations and
previously verified peers. No contact is mandatory or a source of account
authority. A completely isolated new installation with no usable contacts
reports that it needs an introduction. It cannot discover a network from
a name alone.

Reachable Myco HTTP hosts provide read-only `GET /peers` automatically.
Offline `PublicDocument` always includes this route for a directory-backed
node, with an empty RSS channel when there are no public entries.
`SetPublicIntroductions` replaces only host-authorized session listings.
Pass nil to withdraw all. Shutdown clears the list. Never auto-publish
an imported hint. Automatic population by active protocols remains pending.

The [isolated exchange](../journal/published-peers.md) uses a replica
selected by the client, the published registration and a rendezvous
guard circuit independently prepared before delivery. Bind the registration and
service circuit to the same node and directory. Use `PublicDocument`
on receipt of the request. The client checks the expected period
subcredential and requests only `/peers` on virtual port 80. Accept the
canonical Myco XML envelope once, with no redirect or compression.
Parse the hints separately. Their receipt changes no trust or route state.
The [isolated client](../journal/onion-client.md) starts from a locally
selected onion address. It has one minute for three circuits through
the same primary. Fetch from a uniformly sampled signed replica, reserve
at a bandwidth-sampled [rendezvous point](https://spec.torproject.org/rend-spec/rendezvous-protocol.html)
and deliver to the verified introduction. Exclude relays related to the
guard or introduction. The fixture supplies two eligible rendezvous relays. Confirm both
parties reached the same relay before forwarding opaque cells.

One volatile contact per reader and service remembers the verified
period, revision and descriptor digest. Reconnects can reuse an identical
signed descriptor. Reject an older period, lower revision in that period,
changed bytes at equal revision or a different identity. The memory is
updated on authenticated fetch even if the meeting later fails. No
durable client rollback protection is claimed.

Use at most 32 entries, a 16 KiB document and 24 hours of remaining
validity. Each RSS item contains one `myco:bootstrap` element in
`urn:libmyco:peers:1`. Its attributes carry protocol (`ipfs` or `tox`),
canonical checksummed v3 onion address, nonzero virtual port, expected
identity and expiry in Unix seconds. The IPFS identity is an inline
Ed25519 Peer ID in base36 CID form. Supply a distinct device key. Tox
uses a 32-byte bootstrap key in uppercase hex. A bootstrap key is distinct from a user's Tox ID.
No private neighbor table, subscriber list, account inventory or live
connection status is exposed.

Treat entries as untrusted hints. Limit response size, age, fan-out and
retries. Ignore duplicates, unknown formats, stale records and forbidden
destinations before dialing. Verify the expected peer during connection.
Use independent sources when available. Withdraw expired or revoked listings
and disclose that copies of prior listings may persist. A client with valid
native introductions can bypass HTTP entirely. Each subsystem continues
with its own discovery and routing after introduction.

## Public reading

The read-only onion HTTP service sends only **RSS XML and XSLT**.
Publications require explicit approval. Keep administrative interfaces,
native block exchange and DHT traffic separate. Sharing a host may link
accounts. Explain this before publication. A pin grants no publishing rights.

`PublicDocument(ctx, method, target)` implements offline selection for
the profile and stylesheet paths below. Supply the original unmodified
request target up to 160 bytes. Only exact GET requests qualify. An
error always has an empty document. Return approved RSS as `application/xml`
and the local style as `text/xsl` with UTF-8. This method has no socket,
HTTP parser, onion session or headers. `ParseIntroductions` accepts the
canonical RSS format, rejects ambiguous lists and omits expired hints.

| Proposed GET path | Response |
| --- | --- |
| `/peers` | RSS introductions for active protocols, possibly empty |
| `/ipns/{name}/` and `/ipns/{name}/feed.xml` | Identical RSS for the verified public version |
| `/ipns/{name}/feed-{digest}.xsl` | Local stylesheet for the publication |

Serve from the local verified snapshot with XML media types suitable for
the tested readers. Restrict methods, sizes, paths and concurrency. Return
empty error bodies, including for unknown or private names. No HTML pages,
directory listings, raw CID gateway, attachments, remote fetches or writes.

A [native replica reader](../journal/scheduled-profile.md) uses a
locally selected service, independent publisher name and signed record.
On separate authenticated meetings request only the IPNS directory
root or the exact locally known stylesheet filename. Accept only the
canonical Myco XML response within 20 KiB. Reconstruct the signed root
from the returned RSS and local style, require a canonical feed and
compare any returned stylesheet byte for byte to the controlled copy.
Never run downloaded code. This read creates no subscription or block.
It verifies the selected revision without establishing global freshness.

### One publication, several readers

Point IPNS at an immutable directory containing `feed.xml` and its stylesheet.
Reference the stylesheet with `<?xml-stylesheet type="text/xsl" href="feed-{digest}.xsl"?>`
in the RSS prolog. Use the stylesheet digest in both filename and reference
so an update between requests cannot mix versions. The relative path
works from both feed URLs. Retain approved prior stylesheets for a bounded
grace period. Keep any
media as separately verified IPFS objects. Publish a new root when content
or presentation changes. Replicas serve identical bytes. Show publication
time and version without claiming a cached copy is current. Native clients
verify signed records and CIDs independently. Browser readers trust the host.

A supporting browser transforms the XML into accessible HTML locally.
[Chromium has deprecated XSLT](https://developer.chrome.com/docs/web-platform/deprecating-xslt).
Without it a browser may display XML or download the feed. Keep titles,
descriptions, links and item IDs useful in a plain RSS reader. Never send
an HTML fallback or detect clients by user agent.

The stylesheet adds a small, customizable Myco invitation by default.
Explain how to follow the feed, how open clients help other peers and how
to share public copies. Include local project information and label the
[GitHub project](https://github.com/cjtrowbridge/libmyco) as an external
link that may use a browser exit. Keep the invitation out of RSS items.
Native clients read the data directly and omit it. Use a controlled
stylesheet with escaped text and safe links. No scripts, tracking, remote
includes, automatic external loads or publisher-supplied executable markup.

Allow public posts, profiles, citations, recommendations, opted-in subscriptions
and an explicitly published Tox ID. Do not infer relationships from local
state. An unknown linked profile can be copied as a name or opened on another
willing host. No visitor gets an automatic directory of everyone on a device.
Escape untrusted text, restrict URL schemes and serve only safe generated
views in the browser. Different publishers under one host share a browser origin.
Do not serve arbitrary uploaded active HTML or SVG there. See the
[IPFS origin isolation guidance](https://docs.ipfs.tech/how-to/address-ipfs-on-web/).

### Audience boundaries

* Private data stays outside public roots, listings and snapshots.
* A Myco-public feed is readable through willing onion hosts or compatible
  IPFS peers with a route. Serving it publicly can let visitors copy it.
* Conventional IPFS access requires an independently reachable provider.
  A separate external application could distribute a permitted snapshot
  with explicit publisher authorization and rights review. Explain loss
  of control over copies, correlation and persistence first. A copied CID
  alone does not distribute new IPNS updates. Public TCP access through Tor grants no
  permission to mirror, bridge or advertise content automatically.

## Local blocks

M05a uses the [CIDv1 format](https://github.com/multiformats/cid) with
raw bytes, SHA-256 and lowercase unpadded base32. `node.PutBlock(ctx, data)`
returns a CID. `node.ImportBlock(ctx, cid, data)` checks the expected ID
before committing. `node.Block(ctx, cid)` rehashes the stored bytes and
returns an independent copy. A missing object returns `os.ErrNotExist`.
Corrupt data returns `ErrBlock` and never gets silently overwritten.

The profile supports 0 through 1 MiB per block, including empty content.
Use a private data directory. Block bytes are stored in plaintext.
Never put unencrypted private messages or secrets there. A successful
write confers no serving permission. No network fetch, provider record,
chunking or automatic deletion is implied. The local storage allowance applies.

### Single block exchange

`BlockRequest(cid)` emits one 45-byte [Bitswap](https://specs.ipfs.tech/bitswap-protocol/)
wantlist frame for the supported CID profile, priority one and default Block
request. `BlockReply(ctx, name, request)` scopes it to a locally chosen
approved revision. Only the root, feed and style qualify. Return one
length-prefixed payload with CID prefix and bytes. `ImportBlockReply` takes
the independently expected CID, requires an exact frame and delegates digest
verification and atomic storage to `ImportBlock`.

A short session begins with [multistream-select 1.0](https://github.com/libp2p/specs/blob/master/connections/README.md)
selecting [TLS 1.0.0](https://github.com/libp2p/specs/blob/master/tls/tls.md)
as the libp2p protocol ID. TLS itself must be version 1.3 with mutual
device authentication. Inside TLS agree on [Yamux 1.0.0](https://github.com/libp2p/specs/blob/master/yamux/README.md).
Use only client stream 1, at most eight frames per direction and no
more than 20 KiB in one frame. Require SYN and ACK, reject resets and
additional streams. Application selection must match Bitswap 1.2.0 or
Kademlia 1.0.0 as chosen locally. No automatic downgrade. This profile
does not implement arbitrary multiplexing, ping or a sustained session.

The [scheduled block exchange](../journal/published-block.md) adds an
explicitly authorized IPFS service on a separate virtual port. Sharing
this onion links the IPFS device to the document service. Document-only
operation refuses that port. For this experiment bind one approved
reader device and one publication to a worker. Unlock the host device
locally before startup, keep its signing key available for mutual TLS
while the worker runs and clear it after both slots settle. The disposable
onion unlock buffer remains separate. Check the live grant through
`BlockReply` after authentication, including on a previously approved path.

The initiating node requires a locally approved, unexpired IPFS onion,
device identity, virtual port 4001 and expected CID. Limit the operation
to the introduction lifetime. The client authenticates the onion and
device separately. An error ends this attempt without public fallback.
Verify the response against the original CID before storing anything.
Receiving a hint cannot start a connection or authorize sharing.

The isolated block trial uses a dedicated joined onion circuit on
virtual port 4001 or the separately authorized compatibility path.
Require negotiation before grant lookup. Limit the entire session
including TLS to 49 data cells per direction and 15 seconds. Framing
and encryption overhead can lower the usable payload below 20 KiB.
Drop partial state and retry from the beginning with a fresh circuit.
Both peers in the trial use one negotiated stream for one request and
response. Independent peer behavior, full Bitswap, larger transfers and
public compatibility remain open.

## Publication flow

### Implemented offline profile

`Publish(ctx, id, feed, expires)` requires an unlocked publisher. Feed
sequences start at one. Zero is reserved for local tracking. Pass only
public information. `AccountID.Name()` encodes a lowercase base36 CIDv1
libp2p-key with an inline Ed25519 public key. `VerifyRecord(name, signed, now)`
requires the expected name and a nonzero clock. This strict subset of
[IPNS v2](https://specs.ipfs.tech/ipns/ipns-record/) accepts protobuf fields
8 and 9 alone in order, up to 10 KiB. Sign the domain prefix and canonical
DAG-CBOR map with TTL in nanoseconds (five minutes on write), Value as an
`/ipfs/` path, Sequence, UTC RFC3339Nano Validity and end-of-life type 0.
No v1 fields, extensions, other keys or arbitrary paths. Public network
interoperability remains unverified.

The [UnixFS](https://specs.ipfs.tech/unixfs/) directory uses
[DAG-PB](https://ipld.io/specs/codecs/dag-pb/spec/) CIDv1 with the same
hash and encoding as raw blocks. Sorted links identify two raw leaves by
name, CID and byte length. Each RSS 2.0 document uses UTF-8, a relative
stylesheet, `ipns://` channel link, UTC date, stable caller-supplied GUIDs
and `urn:libmyco:1` metadata. Supply title and description, up to 128
linked IPNS names, optional checksum-checked Tox ID and invitation text,
and up to 1,024 posts with unique IDs of 1–256 bytes. One optional
`ipfs://` raw enclosure per post uses a lowercase media type and declared
byte count up to 1 MiB. The whole encoded feed must fit one block.
Native readers use `Feed.Posts` without the browser invitation. Treat text
as plain text. An advertised Tox ID grants no trust or contact permission.

Pass `Signed` and `RSS` to `ImportPublication` with a separately trusted
name. Require the exact supported encoding, stylesheet and signed root.
`Resolve` checks the latest local snapshot, `Revision` a specific sequence.
`Archived` flags expiry even on the newest available local copy. New imports
must be unexpired. Missing local state returns `os.ErrNotExist`. Older or
conflicting imports fail with `ErrRollback` or `ErrConflict`. These checks
depend on preserving local records. Key recovery alone restores no history.
Recover prior signed state before resuming publication on another device.
Concurrent independent writers can conflict. The current scan grows with
directory size. Interrupted writes can leave unreferenced blocks. No DHT
lookup, announcement or serving occurs.

### Full publication path

1. Construct RSS with durable item IDs and its local stylesheet. Treat enclosures as
   separate objects. Decide a portable mapping for content references, links
   and media types before asserting reader compatibility. Never resolve
   embedded web URLs automatically. See the [RSS specification](https://www.rssboard.org/rss-specification).
2. Store immutable bytes locally, producing content identifiers. Specify the
   supported content encoding, block layout, link traversal limits and exact
   bytes covered. Commit complete verified objects before publishing a pointer.
3. Create an authenticated IPNS record naming the new target. Persist the
   signed record, sequence and previous known state. Recover across interruption
   without advertising a missing target or silently reusing a conflicting update.
4. Announce the record and availability within the permitted network. A reader
   checks the intended name, signature, validity and ordering, then verifies
   every selected object. Commit the new view only with a truthful coverage
   description. Keep media progress separate from feed validity.
5. Followers track the **name**, keep the signed evidence and pin selected
   **objects**. Pinning protects local bytes from collection. Advertising,
   transferring, renewing the name and proving freshness are separate acts.
   See [IPNS records](https://docs.ipfs.tech/concepts/ipns/) and
   [IPFS persistence](https://docs.ipfs.tech/concepts/persistence/).

| Observation | Present to the application |
| --- | --- |
| Valid record with required verified data | Latest verified version seen here, time checked and coverage |
| Valid record, missing enclosure | Readable feed with media pending, declined or unavailable |
| Older record or equal sequence with conflicting target | Preserve verified state, surface stale evidence or conflict |
| Expired previously verified record | Historical snapshot with original provenance and expiry, no current resolution claim |
| Unknown time or unreachable peers | Freshness uncertain, retain local view if there is one |
| Retraction in a valid later update | Reflect it in the current view, apply local historical retention policy |

A replica can redistribute Alice's signed evidence but cannot extend its
validity on her behalf. A reader who never received a newer record cannot
know from a signature alone that no newer one exists.

## Retention and consent

Follow tracks an IPNS name and applies its retention policy to verified
updates. A manual feed pin adds a separate claim on verified objects within
the chosen coverage and budget. Unpin releases that claim while following
continues. Unfollow stops tracking and releases only the subscription claim.
Report remaining claims. None of these calls alone permits public serving.

### Local implementation

Call `Follow` with a context, unlocked account ID and IPNS name. The
subscription applies to the latest verified local import, including future
updates. `Pin` takes an additional exact sequence. Both retain the text, root,
signed evidence and local style. Media is excluded. `Claims` lists the
account's durable choices, using zero for a subscription. `Retention`
reports the latest sequence (zero while unresolved), selected sequence,
enclosure count, manual pin and session grant. Pass zero to select the latest.
Claims are plaintext in the private data directory. Following alone
initiates no network activity.

A private [follow operation](../journal/follow-cycle.md) can start with
a separate, locally approved routing peer and expected provider. Reserve
one subscription job before the first name query. Query the same router
for providers after its 15-second replenishment interval. A referral to
another router ends this operation. The full lookup API can return a
referral for separate local approval. Never authorize the returned device
or onion implicitly. Router expiry cancels the lookup even while waiting.
Use a separate onion contact for content. The entire operation shares one
90-second ceiling and one cancellation scope. The host schedules each
attempt. An incoming request cannot trigger one.

The [isolated update](../journal/follow-replica.md) requires a completed
lookup result, a locally approved destination in that result and a
followed name. Recheck the signature, directory, active account and claim.
Reject known rollback and equal-sequence conflict before requesting
content. Reuse an identical verified local revision. Only one such transfer
may run on a node, for at most 90 seconds and within record and route expiry.
Fetch the signed root and its exact RSS leaf on separate authenticated
meetings with the same device. Allow one 15-second replenishment interval.
Keep both replies in memory until verification. Recheck the follow claim
and ordering under the import lock. Store the verified feed, signed pointer,
root and controlled style under the existing budget. No attachment, manual
pin, advertisement or sharing grant is created.

Unfollowing, locking the account, suspending, replacing the directory
or closing interrupts the pending transfer. A remote withdrawal after the
root prevents a new leaf request from being served. The prior revision
remains available on failure. After [partition and restart](../journal/partition-recovery.md),
reload the account and guard checkpoint. Retain the subscription and
manual pins. Discard prior session sharing authority. Reject older signed
targets before contacting a provider, even when the newer provider has
also departed. Scheduled recurring tracking remains open.

`AllowSharing` grants one exact local revision per account and name.
`SharedPublication` selects the newest approved snapshot across unlocked
accounts. `StopSharing`, lock or close withdraws that account's permission.
Another account can still grant access. Imports never advance grants.
No enclosures, provider advertisements or network use are authorized here.

Set `Config.StorageBytes` on open. Zero selects a provisional 64 MiB
logical limit, alongside 8,192 managed files. `Usage` counts unique stored
blocks, pointers, claim markers and leftover staging files. Credential
records, filesystem overhead and unrelated files are outside this allowance.
Serialized writes preflight all new bytes and files. `ErrBudget` defers
growth while preserving reads, duplicate data and existing claims. Increase
the allocation on reopen or release unneeded claims and prune old versions.
This cannot reserve physical disk capacity against other applications.

`PruneRevision` explicitly drops an older local pointer and its unique
RSS and directory blocks. The newest record stays to prevent rollback.
Any account's pin or active grant blocks removal. The common stylesheet
remains. A raw copy of the same RSS has no separate protection. A reference
in an enclosure grants no protection. Cleanup failure after pointer removal
can leave unreferenced blocks. No automatic garbage collection runs.

### Future policies

Evaluate a default that automatically retains verified text and metadata
within a budget, with a bounded rolling allowance for media and explicit
choice before offering copies to others. Explain the resulting
availability and privacy tradeoff at follow time. Never treat the storage
location or a previous download as consent to redistribute private material.

| Policy candidate | Keep |
| --- | --- |
| Metadata | Feed and text only |
| Recent or rolling | Last N items or a time window |
| Budget | Highest-priority items that fit a byte allowance |
| Complete | Available history up to hard limits, reporting omissions |
| Archive | Explicitly chosen historical versions, including retracted items where permitted |
| Manual | Individually selected items until released |

Account for the same block referenced by several subscriptions. A manual pin
survives unfollow. Withdrawing one sharing grant must not silently preserve
that grant through a cached advertisement. Explain any other active grant.
Reserve space before committing large writes. If protected data alone exceeds
a reduced limit, stop growth and give the owner a recovery choice. Do not
promise deletion from independent replicas.

## Private communication

Keep public publishing separate from private delivery. A public pinning policy
is inappropriate for private attachments. Start with two consenting contacts,
authenticate the intended endpoint and exchange a short text. Define precisely
what an acknowledgment covers. Later add opt-in presence, offers for files,
recorded clips and group membership. An asynchronous mailbox would need a
willing storage peer, encrypted payloads, quotas, expiration, duplicate handling
and a delivery receipt model. Treat that as a separate proposal.

### Local Tox identity and consent

`CreateToxIdentity` uses Go X25519 and the [Tox address format](https://toktok.ltd/spec).
Keep the returned 76-character ID and its independent random protection
key in the host. `LoadToxIdentity` requires both. `LockToxIdentity` and
shutdown clear the active entry. No publishing credential, IPFS state or
network is necessary. One file per identity stores the secret, four-byte
nospam value and at most 256 decisions under authenticated encryption.
The filename reveals the public key and length can reveal contact count.
The maximum protected record is 8,616 bytes including the optional delayed delivery grant outside the public content
budget. There is no protection against whole-directory rollback.

Use `Contact` and `SetContact` with the owner ID and an independently
checked peer ID. Bind decisions to the contact public key. Changing
nospam cannot lift a block. Unknown is the default and can record refusal
by removing approval. Blocked requires explicit removal before approval.
A failed policy write locks the identity until the host reopens it.
Neither a checksum nor a local decision proves peer possession. Live
friend requests and protocol proof remain separate requirements.

### Isolated Tox handshake

`ToxDHTKey` creates an ephemeral routing key per unlocked identity.
`OpenToxSession` requires a separately supplied peer routing key and
local approval. Permit one session per peer and 16 per identity.
`Handshake` exchanges [Tox net_crypto](https://toktok.ltd/spec) cookie
request, response and two crypto handshakes. Use 15 seconds for the
whole exchange and a fresh cookie key per attempt. The caller delivers
the 145, 161, 385 and 385 byte packets in order. A session is still
unconfirmed until encrypted data succeeds. Limit this trial to five
minutes and recheck consent on every call. Close, lock or block retires
key material. Expiry is checked lazily. No concurrent initiation recovery,
live DHT, public relay or stock-client interoperability claim.

### Paired relay trial

The internal [Tox TCP relay](https://toktok.ltd/spec) profile requires
two existing, deadline-limited streams and two authorized DHT keys.
Authenticate the relay key separately. Exchange the 128-byte client
and 96-byte server handshakes with fresh temporary keys and nonces.
Each client's first encrypted frame requests the other pinned key.
Issue a route assignment and wait for both reciprocal requests before
notifying either client of a connection. Only one route per stream.
Refuse any third key, address, out-of-band request or unsolicited route.

For text the server accepts only eight alternating frames, covering the cookie
exchange, authenticated session, confirmation, one encrypted data packet
and its acknowledgment. It checks visible packet types and size up to
1,419 framed bytes. Only the endpoints can check inner encrypted content.
A separate locally selected file mode permits one additional encrypted
packet pair per planned chunk, up to fourteen pairs. A remote packet cannot expand the allowance. The relay sees
traffic lengths, timing and the chosen budget.
The caller closes both streams on any error. No address selection,
outbound connection, public relay registration or general tunnel exists.
No keepalives, reconnection or Tox onion routing in this short trial.

`StartRelay` takes the independently verified relay public key and one
text for the initiator, empty text for the recipient. `RelayStep` consumes
the 96-byte server response and six length-prefixed frames. Pass the
returned packet even on the final step. A sender sees completion only
after the authenticated peer acknowledgment. A recipient can receive
the text even if its acknowledgment is lost. The library ends the
session on completion or malformed frames. Close on any interruption.
Never mix these calls with direct session packet methods.

The isolated onion fixture accepts only an empty target on virtual port
33445 on two already joined service circuits. Each stream permits fewer
than 50 cells per direction and has a 15-second timeout. Tests provision
the two service paths and routing keys independently. Relay identity
binding is separate from onion service identity and contact approval.
No persistent relay, route discovery or public Tox trial is implied.

In the [published relay trial](../journal/published-relay.md), a
dedicated host accepts two distinct, independently approved DHT keys
and a separate relay secret. Register and publish both periods before
serving. Require all sixteen receipts. Prepare exactly two primary guard
connections **before** accepting either introduction. Join the two clients
in their agreed order on the current registration. Bound both joins and
the paired exchange together to fifteen seconds. Do not accept a third
participant or trigger replacements on a remote request. Close both
circuits and the registration pair after this one attempt. This policy
has a short rendezvous window and requires local coordination.

Each client uses its own directory, primary, Tox contact and relay pin.
Open only the fixed Tox virtual port. Recheck contact authorization after
meeting and authenticate the relay protocol separately. Consume the
session on every outcome. IPFS device credentials and publication storage
are unnecessary for these three participants.

A relay introduction identifies the relay. An approved Tox ID identifies
the contact. Both parties still need current peer DHT keys for mutual
registration. Locking and reloading rotates the local routing key. Keep
a stale route unavailable until a fresh key is authenticated independently.
Never substitute the long-term key or disclose a contact list via /peers.
The private [response decoder](../journal/tox-key-response.md) accepts a
subset of [Tox onion data responses](https://toktok.ltd/spec). These are
Tox protocol packets, independent of Tor service descriptors. A local
operation creates one return key per unlocked Tox identity for up to
five minutes. Expiry denies use immediately. Replace on the next local
request and discard on suspension, contact policy change or lock.

For one approved sender check the outer `0x86` response under the return
key. Check the inner `0x9c` payload under the expected long-term contact
key, using the same response nonce. Require a positive, increasing
big-endian counter per sender under this return key. Keep at most one
counter per approved contact, up to 256. This is volatile replay state.
The response must be 201 to 366 bytes including one to four packed node
entries. Validate only the framing of those entries and discard them.
No address becomes a dial target. Only the routing key reaches the
session opener, which still requires independent authentication.
The [announcement client](../journal/tox-return-key.md) uses
[documented Tox announce packets](https://toktok.ltd/spec) with two
different locally pinned final nodes. Each 177-byte `0x83` registration
discloses the registering long-term identity to that node. Require local
approval before invoking this private operation. Allow at most one
nonzero challenge per node, answered on the same path. A `0x84` reply
must authenticate under the node key and echo the pending eight bytes.
Treat stored status as a report by the node. It cannot prove reachability.

A separate lookup for the approved contact uses a fresh ephemeral sender
key per node, zero challenge and zero return key field. Require matching
nonzero return keys from both nodes before proceeding. They can collude
or lie. A return key never authenticates the peer. Check the final DHT
key response and session separately. Each operation has one 15-second
deadline and one reservation per unlocked identity. Reject replies
outside 82 to 286 bytes, ignore referral addresses, and cancel on policy
change, suspension, lock or shutdown. Do not retry automatically.

The current final nodes and DHT key sender are fixtures. No Tox onion
path to these nodes is established by this test. Native path construction,
independent node provisioning and protocol comparison remain open.

The [scheduled withdrawal trial](../journal/scheduled-withdrawal.md)
checks a replacement listing against a local pin before another relay
attempt. Losing both the initial relay and the listing host leaves two
separate questions. Can the participants authenticate a replacement
relay, and do they still know one another's current routing keys?

### Isolated delivery

Both endpoints call `Confirm` and pass the result to `Receive` on the
opposite session. Require confirmation before `SendText`. Use authenticated
[Tox data and Messenger packets](https://toktok.ltd/spec), up to 1,400
bytes, including 1 to 1,372 bytes of UTF-8 for a normal message.
The recipient returns a packet request carrying the cumulative receipt
and releases each ordered text once. Acknowledged means peer protocol
acceptance. It says nothing about reading or durable storage.

`Delivery` reports Accepted while one packet is outstanding. `Retry`
retains its sequence and encrypts with a fresh nonce. Track 64 recent
nonce positions and cap each direction at 32,768 packets. Use a new
session on exhaustion. Failed with an error means the session or
sequence cannot establish delivery. After an ambiguous transport loss
reuse the still-live session. Never automatically replay across fresh
sessions. No durable outbox or cross-session text deduplication yet.

`AllowIndicators` enables transient state per session. `SendOnline` and
`SendTyping` use the same ordered channel. `Presence` checks one-minute
online and six-second typing expiry. Disabling removes both hints and
retires a session with a pending outbound indicator. No history or
automatic refresh. Session activity can still suggest availability.

### Private files

Use a subset of [Tox file transfer](https://toktok.ltd/spec) with
normal type, declared length, SHA-256 as the file ID, and one active
transfer per session. `OfferFile` reserves a local copy up to 512 KiB.
`AcceptFile` requires the exact displayed offer and an explicit byte
allowance. Reserve at most 4 MiB of file buffers per node. Advance
`NextFileChunk` after each receipt, up to 1,371 bytes per chunk. Allow
one empty chunk for a zero-length file. Return `ChatEvent.File` only on
verified completion. The host owns those bytes. No private file enters
the public block store. The remote label never selects a path. The host
must choose its own destination and avoid overwriting existing files.

`CancelFile` refuses or ends a transfer. If another packet is still
outstanding, retire the session to stop retries. Disconnect, block and
lock clear partial buffers. An interrupted transfer starts again with a
new offer. No automatic saving, seek, pause, resume or unsolicited fetch.

In the [public packet API](../journal/relay-decision.md) both sides
call `StartRelayFile` with the independently approved relay key. The sender
passes a safe label and up to `MaxRelayFile` bytes (19,194), copied and
charged immediately against the file budget. The receiver passes an
empty label and nil. Process the initial relay response and subsequent framed messages
with `RelayStep` until completion. On `RelayEvent.Offer` pause. Ask the user
or apply a previously approved exact policy. Call `DecideRelayFile`
with the unchanged offer, explicit acceptance or refusal and a local
byte limit. A budget error permits a refusal. Forward the resulting
packet once. Further input while waiting for a decision retires the
session. Never silently accept or extend the relay deadline.

Forward a final packet even with `Done`. A refusal sets `Canceled` on
completion. Only `File` carries verified bytes. A recipient may have
those bytes even after the final acknowledgment is lost. Close on
interruption. Use named fields when constructing `RelayEvent` values
because this experimental structure gained fields.

The private [one-chunk trial](../journal/relay-file.md) now extends to
[short recordings](../journal/relay-clips.md). Both endpoints and the
relay select a local packet budget before starting. The scheduled
receiver must independently approve the label, size, SHA-256 digest
and transfer number. A mismatch sends cancellation without any data.
The public packet caller may refuse after inspecting the offer. Treat
a shorter exchange than the scheduled budget as a possible interruption
even if a refusal was delivered. Never fill the remaining allowance with
unrelated work. Interrupt a partial file by closing the session and
transport. Start any new attempt from a new offer.

The sender releases at most 1,371 bytes after each authenticated
acceptance or cumulative receipt. Require a full chunk of progress until
the final chunk and verify length and digest. Fourteen full chunks use
42 cells plus seven setup and offer cells toward the receiver. This fits
the short stream's 49-cell limit with the tested framing. More
fragmentation can exhaust it earlier. Zero bytes still require one data
packet. The 15-second deadline remains in force. Larger transfers and
real-time user decisions within this window remain open.

### Recorded clips

The host obtains capture and send consent. Pass samples to `VoiceClip`
or frames to `VideoClip`, then use the private file path with `VoiceName`
or `VideoName`. Both names require validated framing before dispatch
and after receipt. The host asks separately before playback. `Voice`
returns a PCM copy. `Video` returns views into the received buffer,
which the host must keep immutable. Neither opens devices or players.

* [WAVE](https://mmsp.ece.mcgill.ca/Documents/AudioFormats/WAVE/WAVE.html)
  uses 16 kHz mono signed 16-bit PCM for up to 15 seconds.
* [YUV4MPEG2](https://manpages.ubuntu.com/manpages/resolute/man5/yuv4mpeg.5.html)
  uses progressive 96×64 planar 4:2:0 video at 5 fps for up to 10 seconds
  without audio. These deliberately small profiles need no external codec.

### Experimental private group text

`JoinGroup` requires three to eight consenting contacts including the
local participant. Each host independently approves the full roster,
shares the same fresh random 32-byte invitation privately and establishes
a fresh confirmed session with each other participant. The consumer sends a fresh invitation
as an approved private file to each member in a separate pair session.
The host expects a specific sender, purpose and size before accepting
the offer. The host supplies the roster separately. A filename never
authorizes a join. No directory or public invitation.

The [Tox custom lossless range](https://github.com/TokTok/c-toxcore/blob/master/toxcore/tox.h)
allows type 191. Within those pair sessions only, use that type, the
SHA-256 digest of `libmyco group v1`, a zero byte, the invitation and
sorted roster public keys, then up to 1,340 UTF-8 text bytes. This is
a libmyco extension. It does not implement native Tox groups. Reserve
the sessions for the group and always distinguish `ChatEvent.Group`
from direct messages. The receiving session identifies the author.

`Group.Send` queues for every member or none. Transport, retries and
acknowledgments remain per recipient. Ordering is per author. A slow
member can stall the group. Closing or blocking any session retires
the entire local group. For leave or removal, each remaining participant
must call `Leave` and form a new group with fresh sessions and invitation.
An isolated participant may continue using the old roster until informed.
Removal protects new group traffic only. It cannot erase old copies or
prevent redistribution by current members.

### Experimental delayed text

For a single approved sender, `GrantMail` generates a random 32-byte
secret for at most 24 hours. Pass it privately to that sender before
disconnecting. The consumer delivers it to the approved sender through a
private file exchange while both are online. It still assumes pinned
identities and prearranged routing keys. This trial uses no Tox mailbox
standard. One grant
per receiving identity, replaced on renewal. Revoke with zero time.
Removing approval clears it. The local encrypted contact record grows by
104 bytes for the peer, secret, accepted packet digest and deadline.

`SealMail` uses the same standard random-nonce AES-GCM implementation as
local protection with the independent grant key. Associated data binds
the purpose and ordered endpoint keys. Keep the exact packet for retries.
Never give the secret to the volunteer. The volunteer explicitly calls
`HoldMail` for one opaque packet of at most 1,400 bytes per node, in memory
for at most 24 hours. Repeated deposits do not extend the deadline.
`HeldMail` copies or discards it. Expiry is enforced at access and the
slot is released on the next operation on it or shutdown. The volunteer
host authorizes deposit and pickup. It can observe length and timing,
drop, delay or copy ciphertext. There is no forwarding or durability
guarantee. Both deadlines assume trustworthy local clocks.

The consumer tests a willing third participant with separate pair sessions
for deposit and pickup. Only ciphertext goes into the volunteer slot.
The first receipt is lost. After retry the host temporarily holds the
opaque 28-byte receipt in memory and transfers it back in a new pair
session. This is an explicit test action with all roles prearranged.
It adds no automatic routing or receipt queue. The volunteer can link
both contacts. A host must obtain consent before disclosing this link.

`ReceiveMail` authenticates, checks approval and records one digest
before returning text. Replays of the accepted packet return only a
receipt. A crash after recording can lose display. Storage rollback
can undo suppression. `MailAccepted` verifies an authenticated empty
message bound to the receipt purpose and exact packet digest. This
distinguishes endpoint acceptance from volunteer storage, assuming
honest endpoints. Either secret holder could produce it. It proves
neither human reading nor delivery to a third party. Expiry denies
access through the API without guaranteeing physical erasure.

### Compatibility

Evaluate Tox on three levels.

| Level | Question | Evidence needed |
| --- | --- | --- |
| Behavior | Can two libmyco clients offer the expected experience? | External-client scenarios and failure behavior |
| Protocol subset | Can an original implementation use documented Tox formats or state transitions within this network? | Versioned profile, independent vectors and explicit deviations |
| Public interoperability | Can a specified unmodified client actually connect and exchange the named feature? | A reproducible exchange satisfying all local network constraints |

Prefer a compatible subset if it meets the constraints. If only equivalent
behavior is practical, describe the difference and seek a product decision
before substituting it for a promised protocol. The [Tox specification](https://toktok.ltd/spec)
includes TCP and UDP. Tox's own onion routing terminology does not imply Tor
onion service support. A TCP relay path alone proves neither destination
isolation nor full interoperability.

## Real-time limits

A recorded clip can arrive late and still have full value. In a call, ordered
stream delivery can hold newer media behind late bytes. More buffering can
smooth playback while worsening conversation. Additional senders and listeners
increase bandwidth and state. Measure each topology separately.

Consider push-to-talk, audio-only, reduced video quality or recorded messages
as explicit alternatives when the intended experience fails. No automatic
direct connection, forced camera start or unapproved switch in privacy policy.
The most useful research outcome may be a precise account of what cannot be
delivered on a given device or path.
