// Walk a bounded IPFS referral graph without a dialer or public gateway.
// Verify records separately from the authenticity of a routing connection.
package myco

import (
	"bytes"
	"context"
	"crypto/sha256"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

const maxQueries = 20
const maxCandidates = 64

type candidate struct {
	peer    Provider
	digest  [32]byte
	expires int64
	tried   bool
}

func hint(p Introduction, now int64) bool {
	return p.Protocol == "ipfs" && p.Port == providerPort && p.valid(now)
}

func candidateFor(p Provider, expires int64) candidate {
	k, _ := nameKey(p.PeerID)
	return candidate{peer: p, digest: sha256.Sum256(peerBytes(k)), expires: expires}
}

func closest(peers []candidate, key []byte) {
	target := sha256.Sum256(key)
	slices.SortFunc(peers, func(x, y candidate) int {
		for i, a := range target {
			if x.digest[i] != y.digest[i] {
				return int(x.digest[i]^a) - int(y.digest[i]^a)
			}
		}
		return 0
	})
}

// SetRoutingPeers replaces only the session's public native IPFS referrals.
// They are independent of the HTTP introduction list. Nil withdraws all.
func (n *Node) SetRoutingPeers(ctx context.Context, peers []Introduction) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	if n.suspended && len(peers) > 0 {
		return ErrSuspended
	}
	if !uniquePeers(peers, now) {
		return ErrIntroduction
	}
	var routes []candidate
	for _, p := range peers {
		if !hint(p, now) {
			return ErrIntroduction
		}
		routes = append(routes, candidateFor(Provider{strings.Clone(p.Identity), strings.Clone(p.Onion)}, p.Expires))
	}
	n.routes = routes
	return nil
}

func (n *Node) referrals(msg, key []byte, now int64) ([]byte, error) {
	validValue := msg[1] == valueQuery && len(key) == 44 && bytes.HasPrefix(key, []byte("/ipns/\x00\x24\x08\x01\x12\x20"))
	validRoot := msg[1] == providerQuery && len(key) == 34 && key[0] == 18 && key[1] == 32
	if !validValue && !validRoot {
		return nil, ErrRouting
	}
	closest(n.routes, key)
	var answer []byte
	count := 0
	for _, p := range n.routes {
		if p.expires <= now {
			continue
		}
		id, _ := nameKey(p.peer.PeerID)
		answer = protoBytes(answer, 66, providerPeer(id, p.peer.Onion))
		count++
		if count == 20 {
			break
		}
	}
	if count == 0 {
		return nil, ErrUnavailable
	}
	return framed(append(bytes.Clone(msg), answer...)), nil
}

// LookupStep is either one pending authenticated onion query or a result.
// Providers remain untrusted until the peer and requested blocks verify.
type LookupStep struct {
	Peer      Provider
	Request   []byte
	Record    Record
	Signed    []byte
	Providers []Provider
}

// Lookup is session-local. Never copy it or persist its referrals.
type Lookup struct {
	owner     *Node
	epoch     *directory.Consensus
	mu        sync.Mutex
	name      string
	deadline  time.Time
	peers     []candidate
	pending   Provider
	request   []byte
	queries   int
	versions  map[uint64][32]byte
	result    LookupStep
	providers bool
	visited   bool
	done      bool
}

// DirectoryLookup binds the packet exchange to this node's most recent
// authenticated directory. Refresh after restart or suspension. The caller
// still owns cancellation of any operation outside the node.
func (n *Node) DirectoryLookup(ctx context.Context, name string, seeds []Introduction) (*Lookup, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.serving(ctx)
	if err != nil {
		return nil, err
	}
	if !n.current(n.directory, time.Now()) {
		return nil, ErrDirectory
	}
	l, err := StartLookup(name, seeds)
	if err != nil {
		return nil, err
	}
	l.owner = n
	l.epoch = n.directory
	return l, nil
}

func (n *Node) current(epoch *directory.Consensus, now time.Time) bool {
	return epoch != nil && n.directory == epoch && !now.Before(epoch.ValidAfter) && now.Before(epoch.ValidUntil)
}

// StartLookup takes an independent publisher name and native introductions.
// A lookup emits no traffic. Each phase visits at most 20 distinct peers.
func StartLookup(name string, seeds []Introduction) (*Lookup, error) {
	req, err := ValueRequest(name)
	if err != nil || len(seeds) > MaxIntroductions {
		return nil, ErrRouting
	}
	now := time.Now()
	l := &Lookup{name: strings.Clone(name), deadline: now.Add(time.Minute), request: req, versions: make(map[uint64][32]byte)}
	for _, seed := range seeds {
		if hint(seed, now.Unix()) {
			l.add(Provider{strings.Clone(seed.Identity), strings.Clone(seed.Onion)}, seed.Expires)
		}
	}
	if len(l.peers) == 0 {
		return nil, ErrUnavailable
	}
	return l, nil
}

func (l *Lookup) add(p Provider, expires int64) {
	if len(l.peers) >= maxCandidates {
		return
	}
	for _, old := range l.peers {
		if old.peer.PeerID == p.PeerID || old.peer.Onion == p.Onion {
			return
		}
	}
	l.peers = append(l.peers, candidateFor(p, expires))
}

func (l *Lookup) learn(raw []byte) error {
	tail, ok := bytes.CutPrefix(unframe(raw), unframe(l.request))
	if !ok || len(tail) == 0 {
		return nil
	}
	if tail[0] == 66 {
		var hints []Provider
		for len(tail) > 0 {
			entry, rest := protoTake(tail, 66)
			p, err := parseProvider(entry)
			if err != nil || len(hints) >= 20 {
				return nil
			}
			hints = append(hints, p)
			tail = rest
		}
		for _, p := range hints {
			l.add(p, l.deadline.Unix())
		}
		return nil
	}
	if l.providers {
		peers, err := ReadProviders(l.result.Record.Root, raw)
		if err != nil {
			return nil
		}
		for _, p := range peers {
			for _, old := range l.result.Providers {
				if p.PeerID == old.PeerID && p.Onion != old.Onion {
					return ErrConflict
				}
			}
			if len(l.result.Providers) < 20 && !slices.Contains(l.result.Providers, p) {
				l.result.Providers = append(l.result.Providers, p)
			}
		}
		return nil
	}
	record, signed, err := ReadValue(l.name, raw)
	if err != nil {
		return nil
	}
	hash := sha256.Sum256(signed)
	old, seen := l.versions[record.Sequence]
	if seen && hash != old {
		return ErrConflict
	}
	l.versions[record.Sequence] = hash
	if l.result.Signed == nil || record.Sequence > l.result.Record.Sequence {
		l.result.Record = record
		l.result.Signed = signed
	}
	return nil
}

// Next starts with the zero Provider and nil bytes. Then pass the exact
// contacted endpoint and its response, or nil after a failed attempt.
// A result has nil Request. A terminal error consumes the lookup.
func (l *Lookup) Next(ctx context.Context, from Provider, reply []byte) (LookupStep, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.next(ctx, from, reply)
}

func (l *Lookup) next(ctx context.Context, from Provider, reply []byte) (LookupStep, error) {
	if ctx == nil || l.done || l.request == nil || from != l.pending || from == (Provider{}) && len(reply) != 0 {
		return LookupStep{}, ErrRouting
	}
	l.done = true
	if ctx.Err() != nil {
		return LookupStep{}, ctx.Err()
	}
	now := time.Now()
	if l.owner != nil {
		n := l.owner
		n.mu.Lock()
		defer n.mu.Unlock()
		err := n.serving(ctx)
		if err != nil {
			return LookupStep{}, err
		}
		now = time.Now()
		if !n.current(l.epoch, now) {
			return LookupStep{}, ErrDirectory
		}
	}
	if !now.Before(l.deadline) {
		return LookupStep{}, ErrExpired
	}
	err := l.learn(reply)
	if err != nil {
		return LookupStep{}, err
	}
	for {
		closest(l.peers, l.request[5:])
		for i, p := range l.peers {
			if p.tried || p.expires <= now.Unix() || l.queries >= maxQueries {
				continue
			}
			l.peers[i].tried = true
			l.queries++
			l.pending = p.peer
			l.visited = false
			l.done = false
			return LookupStep{Peer: p.peer, Request: bytes.Clone(l.request)}, nil
		}
		if l.result.Signed == nil {
			return LookupStep{}, ErrUnavailable
		}
		if !now.Before(l.result.Record.Expires) {
			return LookupStep{}, ErrExpired
		}
		if l.providers {
			if len(l.result.Providers) == 0 {
				return LookupStep{}, ErrUnavailable
			}
			return l.result, nil
		}
		l.providers = true
		l.request, err = ProviderRequest(l.result.Record.Root)
		if err != nil {
			return LookupStep{}, err
		}
		l.queries = 0
		for i := range l.peers {
			l.peers[i].tried = false
		}
	}
}
