// Check a proposed stable IPv4 path against the exact signed directory.
// Only validated descriptors supply identities, circuit keys and families.
package directory

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Hop struct {
	IPFSClient, ToxClient           bool
	Introduction, Rendezvous, HSDir bool
	Endpoint                        netip.AddrPort
	Identity                        [20]byte
	Ed25519, Ntor                   [32]byte
}

type Path struct {
	hops       [3]Hop
	start, end time.Time
}

// Hops returns copies only while the directory remains live.
func (p Path) Hops(now time.Time) ([3]Hop, error) {
	if now.Before(p.start) || !now.Before(p.end) {
		return [3]Hop{}, ErrTime
	}
	return p.hops, nil
}

func supports(protocols, name string, version uint64) bool {
	found, matched := false, false
	for field := range strings.SplitSeq(protocols, " ") {
		key, list, _ := strings.Cut(field, "=")
		if key != name {
			continue
		}
		if found {
			return false
		}
		found = true
		for item := range strings.SplitSeq(list, ",") {
			first, last, pair := strings.Cut(item, "-")
			low, err := strconv.ParseUint(first, 10, 16)
			if err != nil {
				return false
			}
			high := low
			if pair {
				high, err = strconv.ParseUint(last, 10, 16)
				if err != nil || high < low {
					return false
				}
			}
			matched = matched || low <= version && version <= high
		}
	}
	return matched
}

func related(a, b Relay, x, y Keys) bool {
	if a.Identity == b.Identity || x.Ed25519 == y.Ed25519 || x.Ntor == y.Ntor ||
		netip.PrefixFrom(a.Endpoint.Addr(), 16).Contains(b.Endpoint.Addr()) {
		return true
	}
	if slices.Contains(x.Family, fmt.Sprintf("$%X", b.Identity)) || slices.Contains(x.Family, strings.ToLower(b.nickname)) {
		return true
	}
	for _, id := range x.FamilyIDs {
		_, ok := slices.BinarySearch(y.FamilyIDs, id)
		if ok {
			return true
		}
	}
	return false
}

// StablePath validates a proposed route. Selection of middle and endpoint,
// guard confirmation and availability policy are independent obligations.
func (s Snapshot) StablePath(now time.Time, sample GuardSample, indices [3]int, descriptors [3][]byte) (Path, error) {
	guards, err := s.Listed(now, sample)
	if err != nil || !slices.Contains(guards, indices[0]) {
		return Path{}, ErrGuards
	}
	var keys [3]Keys
	route := Path{start: s.ValidAfter, end: s.ValidUntil}
	for i, index := range indices {
		keys[i], err = s.Keys(index, descriptors[i], now)
		if err != nil {
			return Path{}, err
		}
		r := s.Relays[index]
		if !r.eligible(i == 2) {
			return Path{}, ErrFormat
		}
		for j := range i {
			other := s.Relays[indices[j]]
			if related(r, other, keys[i], keys[j]) || related(other, r, keys[j], keys[i]) {
				return Path{}, ErrFormat
			}
		}
		route.hops[i] = r.hop(keys[i], i == 2)
	}
	return route, nil
}

// ValidUntil bounds the lifetime of remote TCP policy hints.
func (p Path) ValidUntil() time.Time {
	return p.end
}

func (r Relay) eligible(endpoint bool) bool {
	return r.Fast && r.Stable && (!endpoint || !r.MiddleOnly) && r.Identity != [20]byte{} &&
		supports(r.protocols, "Relay", 4) && supports(r.protocols, "Link", 4) && supports(r.protocols, "LinkAuth", 3)
}

// Introduction resolves only an authenticated relay in this signed snapshot.
// Call PathTo before building a circuit to its index.
func (s Snapshot) Introduction(now time.Time, id [20]byte, docs map[[32]byte][]byte) (int, Hop, error) {
	for i, r := range s.Relays {
		if r.Identity != id {
			continue
		}
		keys, err := s.Keys(i, docs[r.Descriptor], now)
		if err != nil || !r.eligible(true) || !supports(r.protocols, "HSIntro", 4) {
			break
		}
		return i, Hop{Introduction: true, Identity: id, Endpoint: r.Endpoint, Ed25519: keys.Ed25519, Ntor: keys.Ntor}, nil
	}
	return -1, Hop{}, ErrFormat
}

// GuardHop checks the authenticated first hop before a service waits for
// introductions. The primary owner separately verifies sample membership.
func (s Snapshot) GuardHop(now time.Time, index int, docs map[[32]byte][]byte) (Hop, error) {
	if index < 0 || index >= len(s.Relays) {
		return Hop{}, ErrGuards
	}
	r := s.Relays[index]
	k, err := s.Keys(index, docs[r.Descriptor], now)
	if err != nil || !r.GuardFlags() || !r.eligible(false) {
		return Hop{}, ErrGuards
	}
	return r.hop(k, false), nil
}

func (r Relay) hop(keys Keys, terminal bool) Hop {
	outbound := terminal && r.Exit && !r.BadExit
	return Hop{IPFSClient: outbound && keys.ports.block, ToxClient: outbound && keys.ports.chat, Endpoint: r.Endpoint, Identity: r.Identity, Ed25519: keys.Ed25519, Ntor: keys.Ntor,
		HSDir: r.HSDir && supports(r.protocols, "HSDir", 2), Introduction: supports(r.protocols, "HSIntro", 4), Rendezvous: supports(r.protocols, "HSRend", 2)}
}
