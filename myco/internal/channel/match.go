// Prepare one authenticated guard before accepting an introduction.
// Match a signed rendezvous relay without any capability to open a stream.
package channel

import (
	"context"
	"net"
	"slices"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

// Prepare authenticates only the primary. The caller owns the circuit
// until Close, including on a failed or canceled Join.
func (o *Owner) Prepare(ctx context.Context, conn net.Conn, epoch *directory.Consensus, guard int, docs map[[32]byte][]byte) (*Circuit, error) {
	return o.attach(ctx, conn, epoch, func(p *Primaries, link net.Conn, s directory.Snapshot) (*Circuit, error) {
		now := time.Now()
		i, err := p.Next(s, now)
		if err != nil || i != guard {
			link.Close()
			return nil, ErrLink
		}
		first, err := s.GuardHop(now, i, docs)
		if err != nil {
			link.Close()
			return nil, ErrLink
		}
		slot := slices.Index(p.sample, first.Identity)
		c, err := buildFirst(ctx, link, first, &p.retry[slot])
		if err != nil {
			return nil, err
		}
		c.validUntil = s.ValidUntil
		return c, nil
	})
}

// Join consumes one prepared guard. Only a signed Tor relay can be used,
// exclusively for RENDEZVOUS1 on the existing connection.
func (o *Owner) Join(ctx context.Context, p *Publication, slot int, c *Circuit, docs map[[32]byte][]byte) error {
	if p == nil || p.owner != o || slot < 0 || slot >= len(p.periods) || !p.current() || !o.owns(p.epoch, c) {
		return ErrLink
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.role != 0 || len(c.layers) != 1 {
		return ErrLink
	}
	c.role = 35
	period := p.periods[slot]
	raw, err := period.intro.Receive(ctx)
	if err != nil || !p.current() {
		return ErrLink
	}
	o.mu.Lock()
	s := o.snapshot
	sample := o.guards.sample
	o.mu.Unlock()
	var hops [3]directory.Hop
	response, keys, err := period.service.accept(raw, func(id [20]byte) directory.Hop {
		for _, entry := range p.periods {
			if entry.hop.Identity == id {
				return directory.Hop{}
			}
		}
		first, last := -1, -1
		for i, r := range s.Relays {
			if r.Identity == c.endpoint.Identity {
				first = i
			}
			if r.Identity == id {
				last = i
			}
		}
		path, err := s.PathTo(time.Now(), sample, first, last, docs)
		if err != nil {
			return directory.Hop{}
		}
		hops, err = path.Hops(time.Now())
		if err != nil || hops[0] != c.endpoint {
			return directory.Hop{}
		}
		return hops[2]
	})
	if err != nil {
		return err
	}
	defer clear(keys[:])
	if !p.current() || ctx.Err() != nil {
		return ErrLink
	}
	err = c.completePath(ctx, hops)
	if err != nil || !p.current() || !time.Now().Before(c.validUntil) {
		return ErrLink
	}
	return c.confirmMeeting(ctx, response, keys)
}
