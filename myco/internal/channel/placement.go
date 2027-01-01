// Bind the service identity and operation to live consensus replica choices.
// A blinded identity or arbitrary relay address alone cannot authorize a request.
package channel

import (
	"crypto/rand"
	"math/big"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

type Target struct {
	digest     [32]byte
	index      int
	hop        directory.Hop
	start, end time.Time
	upload     bool
	period     Period
	number     uint64
}

// Index identifies the endpoint for StablePath within this same snapshot.
func (t Target) Index() int {
	return t.index
}

func (t Target) allows(h directory.Hop, upload bool, now time.Time) bool {
	return t.upload == upload && !now.Before(t.start) && now.Before(t.end) && h.HSDir &&
		t.hop.Ed25519 == h.Ed25519 && t.hop.Identity == h.Identity && t.hop.Ntor == h.Ntor && t.hop.Endpoint == h.Endpoint
}

// FetchTarget selects one current replica uniformly. A failure cannot
// substitute an unrelated endpoint or fall back to another transport.
func FetchTarget(s directory.Snapshot, docs map[[32]byte][]byte, identity [32]byte, now time.Time) (Target, error) {
	periods, current, err := s.Periods(now)
	if err != nil {
		return Target{}, err
	}
	targets, err := placements(s, docs, identity, periods[current], false, now)
	if err != nil {
		return Target{}, err
	}
	choice, err := rand.Int(rand.Reader, big.NewInt(int64(len(targets))))
	if err != nil {
		return Target{}, ErrLink
	}
	return targets[choice.Int64()], nil
}

// UploadTargets requires an active period supplied by Snapshot.Periods.
func UploadTargets(s directory.Snapshot, docs map[[32]byte][]byte, identity [32]byte, number uint64, now time.Time) ([]Target, error) {
	return placements(s, docs, identity, number, true, now)
}

func placements(s directory.Snapshot, docs map[[32]byte][]byte, identity [32]byte, number uint64, upload bool, now time.Time) ([]Target, error) {
	period, err := Derive(identity, number)
	if err != nil {
		return nil, err
	}
	indices, err := s.Directories(now, docs, period.Blinded, number, upload)
	if err != nil {
		return nil, err
	}
	targets := make([]Target, len(indices))
	for i, index := range indices {
		r := s.Relays[index]
		keys, err := s.Keys(index, docs[r.Descriptor], now)
		if err != nil {
			return nil, err
		}
		h := directory.Hop{Identity: r.Identity, Ed25519: keys.Ed25519, Ntor: keys.Ntor, Endpoint: r.Endpoint}
		targets[i] = Target{s.Digest, index, h, s.ValidAfter, s.ValidUntil, upload, period, number}
	}
	return targets, nil
}
