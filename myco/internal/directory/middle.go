// Select a bandwidth-weighted middle for a fixed guard and endpoint.
// Validate all three descriptor bindings before returning a path.
package directory

import (
	"crypto/rand"
	"io"
	"time"
)

func (w guardWeights) middleWeight(r Relay) uint64 {
	if w.present != 15 || !r.Fast || !r.Stable || r.NoEdConsensus {
		return 0
	}
	role := 0
	if r.Guard {
		role++
	}
	if r.Exit && !r.BadExit {
		role += 2
	}
	return w.middle[role] * uint64(r.Bandwidth)
}

// PathTo requires a previously authenticated snapshot and cached descriptors.
// The first and last indexes never change during selection.
func (s Snapshot) PathTo(now time.Time, sample GuardSample, first, last int, docs map[[32]byte][]byte) (Path, error) {
	return s.pathTo(now, sample, first, last, docs, rand.Reader)
}

func (s Snapshot) pathTo(now time.Time, sample GuardSample, first, last int, docs map[[32]byte][]byte, random io.Reader) (Path, error) {
	if first < 0 || last < 0 || first >= len(s.Relays) || last >= len(s.Relays) || first == last || len(s.Relays) > maxRelays {
		return Path{}, ErrFormat
	}
	if now.Before(s.ValidAfter) || !now.Before(s.ValidUntil) {
		return Path{}, ErrTime
	}
	weights := make([]uint64, len(s.Relays))
	var total uint64
	for i, r := range s.Relays {
		if i != first && i != last && len(docs[r.Descriptor]) > 0 {
			weights[i] = s.weights.middleWeight(r)
			total += weights[i]
		}
	}
	raw := [3][]byte{docs[s.Relays[first].Descriptor], nil, docs[s.Relays[last].Descriptor]}
	// Bound repeated microdescriptor and family checks even for hostile inputs.
	for attempts := 0; attempts < 32 && total > 0; attempts++ {
		middle, err := draw(random, weights, &total)
		if err != nil {
			return Path{}, err
		}
		raw[1] = docs[s.Relays[middle].Descriptor]
		path, err := s.StablePath(now, sample, [3]int{first, middle, last}, raw)
		if err != ErrFormat {
			return path, err
		}
	}
	return Path{}, ErrFormat
}

// Introductions draws two separate service endpoints by signed bandwidth.
// Keep the first guard fixed. Full path validation follows in PathTo.
func (s Snapshot) Introductions(now time.Time, guard int, docs map[[32]byte][]byte) ([2]int, error) {
	return s.serviceEndpoints(now, guard, -1, docs)
}

// Rendezvous chooses a separate HSRend relay for a verified introduction.
func (s Snapshot) Rendezvous(now time.Time, guard, intro int, docs map[[32]byte][]byte) (int, error) {
	if intro < 0 || intro >= len(s.Relays) || intro == guard {
		return -1, ErrFormat
	}
	pair, err := s.serviceEndpoints(now, guard, intro, docs)
	if err != nil {
		return -1, err
	}
	return pair[1], nil
}

func (s Snapshot) serviceEndpoints(now time.Time, guard, intro int, docs map[[32]byte][]byte) ([2]int, error) {
	var pair [2]int
	if guard < 0 || guard >= len(s.Relays) || len(s.Relays) > maxRelays {
		return pair, ErrFormat
	}
	first := s.Relays[guard]
	root, err := s.Keys(guard, docs[first.Descriptor], now)
	if err != nil {
		return pair, err
	}
	var previous Keys
	found := intro >= 0
	protocol, version := "HSIntro", uint64(4)
	if found {
		relay := s.Relays[intro]
		previous, err = s.Keys(intro, docs[relay.Descriptor], now)
		if err != nil || !relay.eligible(true) || !supports(relay.protocols, "HSIntro", 4) || related(first, relay, root, previous) || related(relay, first, previous, root) {
			return pair, ErrFormat
		}
		pair[0] = intro
		protocol, version = "HSRend", 2
	}
	weights := make([]uint64, len(s.Relays))
	var total uint64
	for i, r := range s.Relays {
		if i != guard && i != intro && !r.NoEdConsensus && len(docs[r.Descriptor]) > 0 && r.eligible(true) && supports(r.protocols, protocol, version) {
			weights[i] = uint64(r.Bandwidth)
			total += weights[i]
		}
	}
	for attempts := 0; attempts < 32 && total > 0; attempts++ {
		i, err := draw(rand.Reader, weights, &total)
		if err != nil {
			return [2]int{}, err
		}
		r := s.Relays[i]
		k, err := s.Keys(i, docs[r.Descriptor], now)
		if err != nil || related(first, r, root, k) || related(r, first, k, root) {
			continue
		}
		if !found {
			pair[0], previous, found = i, k, true
			continue
		}
		other := s.Relays[pair[0]]
		if !related(other, r, previous, k) && !related(r, other, k, previous) {
			pair[1] = i
			return pair, nil
		}
	}
	return [2]int{}, ErrFormat
}
