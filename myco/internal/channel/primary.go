// Reuse the first three sampled guards across authenticated snapshots.
// Only a failed first hop affects the retry timer. No dialing or resampling.
package channel

import (
	"context"
	"net"
	"slices"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

type guardRetry struct {
	since, next time.Time
}

func (r *guardRetry) failed(now time.Time) {
	if r.since.IsZero() {
		r.since = now
	}
	delay := 10 * time.Minute
	age := now.Sub(r.since)
	switch {
	case age >= 168*time.Hour:
		delay = 9 * time.Hour
	case age >= 96*time.Hour:
		delay = 4 * time.Hour
	case age >= 6*time.Hour:
		delay = 90 * time.Minute
	}
	r.next = now.Add(delay)
}

// Primaries belongs to one serial circuit builder. Retry state is volatile.
type Primaries struct {
	sample directory.GuardSample
	retry  [3]guardRetry
}

func NewPrimaries(sample directory.GuardSample) *Primaries {
	return &Primaries{sample: slices.Clone(sample[:min(3, len(sample))])}
}

// Next returns a snapshot index. Never fill a temporarily unavailable slot.
func (p *Primaries) Next(s directory.Snapshot, now time.Time) (int, error) {
	listed, err := s.Listed(now, p.sample)
	if err != nil {
		return -1, err
	}
	for _, i := range listed {
		slot := slices.Index(p.sample, s.Relays[i].Identity)
		if !now.Before(p.retry[slot].next) {
			return i, nil
		}
	}
	return -1, directory.ErrGuards
}

// Build rechecks selection and the entire path before sending any cells.
// Supply an isolated connection for the index returned by Next.
func (p *Primaries) Build(ctx context.Context, conn net.Conn, s directory.Snapshot, indices [3]int, descriptors [3][]byte) (*Circuit, error) {
	now := time.Now()
	i, err := p.Next(s, now)
	if err != nil || i != indices[0] {
		conn.Close()
		return nil, directory.ErrGuards
	}
	path, err := s.StablePath(now, p.sample, indices, descriptors)
	if err != nil {
		conn.Close()
		return nil, err
	}
	slot := slices.Index(p.sample, s.Relays[i].Identity)
	return buildPath(ctx, conn, path, &p.retry[slot])
}
