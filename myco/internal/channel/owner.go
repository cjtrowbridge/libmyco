// Own dedicated client links for one authenticated directory at a time.
// No dialer. An isolated stream may attach only to the current primary.
package channel

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

const maxLinks = 16

// Owner is a node's private circuit budget. Never copy after first use.
type Owner struct {
	mu       sync.Mutex
	snapshot directory.Snapshot
	epoch    *directory.Consensus
	guards   *Primaries
	building bool
	waiting  context.CancelFunc
	links    map[*ownedConn]struct{}
	expiry   *time.Timer
}

type ownedConn struct {
	net.Conn
	owner *Owner
}

func (c *ownedConn) Close() error {
	o := c.owner
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.links, c)
	return c.Conn.Close()
}

// Install takes immutable authenticated inputs after durable checkpointing.
// Keep guard retry history across ordinary updates and suspension.
func (o *Owner) Install(s directory.Snapshot, sample directory.GuardSample) *directory.Consensus {
	o.mu.Lock()
	defer o.mu.Unlock()
	primary := sample[:min(3, len(sample))]
	same := o.guards != nil && slices.Equal(primary, o.guards.sample)
	if same && o.epoch != nil && o.epoch.Digest == s.Digest {
		return o.epoch
	}
	o.retire()
	if !same {
		o.guards = NewPrimaries(primary)
	}
	epoch := s.Consensus
	o.epoch = &epoch
	o.snapshot = s
	return o.epoch
}

// Retire interrupts established and pending streams, including a stalled
// handshake. Do not wait for any circuit lock or network exchange.
func (o *Owner) Retire() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.retire()
}

func (o *Owner) retire() {
	if o.waiting != nil {
		o.waiting()
	}
	if o.expiry != nil {
		o.expiry.Stop()
		o.expiry = nil
	}
	for c := range o.links {
		c.Conn.Close()
	}
	o.links = nil
	o.epoch = nil
	o.snapshot = directory.Snapshot{}
}

func (o *Owner) expire(epoch *directory.Consensus) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if epoch == o.epoch {
		o.retire()
	}
}

// Guard returns only a current index into the same authenticated snapshot.
func (o *Owner) Guard(epoch *directory.Consensus) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.guard(epoch)
}

func (o *Owner) guard(epoch *directory.Consensus) (int, error) {
	if epoch == nil || epoch != o.epoch || o.building || len(o.links) >= maxLinks {
		return -1, ErrLink
	}
	return o.guards.Next(o.snapshot, time.Now())
}

// Build takes ownership of conn. Reserve a slot before any protocol I/O.
// Only the serialized build updates retry state, and only in its own epoch.
func (o *Owner) Build(ctx context.Context, conn net.Conn, epoch *directory.Consensus, guard, endpoint int, docs map[[32]byte][]byte) (*Circuit, error) {
	return o.attach(ctx, conn, epoch, func(p *Primaries, link net.Conn, s directory.Snapshot) (*Circuit, error) {
		return p.Build(ctx, link, s, guard, endpoint, docs)
	})
}

func (o *Owner) attach(ctx context.Context, conn net.Conn, epoch *directory.Consensus, build func(*Primaries, net.Conn, directory.Snapshot) (*Circuit, error)) (*Circuit, error) {
	o.mu.Lock()
	if epoch == nil || epoch != o.epoch || o.building || len(o.links) >= maxLinks || !time.Now().Before(epoch.ValidUntil) {
		o.mu.Unlock()
		conn.Close()
		return nil, ErrLink
	}
	if o.links == nil {
		o.links = make(map[*ownedConn]struct{})
		o.expiry = time.AfterFunc(time.Until(epoch.ValidUntil), func() {
			o.expire(epoch)
		})
	}
	link := &ownedConn{conn, o}
	o.links[link] = struct{}{}
	o.building = true
	guards, s := *o.guards, o.snapshot
	o.mu.Unlock()

	c, err := build(&guards, link, s)
	o.mu.Lock()
	o.building = false
	current := o.epoch == epoch && time.Now().Before(epoch.ValidUntil)
	if current {
		o.guards.retry = guards.retry
	}
	o.mu.Unlock()
	if !current || ctx.Err() != nil {
		if c != nil {
			c.Close()
		}
		return nil, ErrLink
	}
	return c, err
}

// Introductions selects both endpoints locally before requesting a stream.
func (o *Owner) Introductions(epoch *directory.Consensus, docs map[[32]byte][]byte) (int, [2]int, error) {
	o.mu.Lock()
	guard, err := o.guard(epoch)
	s := o.snapshot
	o.mu.Unlock()
	if err != nil {
		return -1, [2]int{}, err
	}
	pair, err := s.Introductions(time.Now(), guard, docs)
	return guard, pair, err
}

// Acquire owns the interval before a stream exists. The internal source
// must respect cancellation and return a connection independent of ctx.
// Build or Prepare must take ownership immediately after success.
func (o *Owner) Acquire(ctx context.Context, epoch *directory.Consensus, guard int, open GuardStream) (net.Conn, error) {
	return o.acquire(ctx, epoch, guard, open, true)
}

// Cold seed streams share the build budget but cannot affect guard health.
func (o *Owner) acquire(ctx context.Context, epoch *directory.Consensus, guard int, open GuardStream, primary bool) (net.Conn, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	o.mu.Lock()
	current, err := o.guard(epoch)
	if err != nil || current != guard || open == nil {
		o.mu.Unlock()
		return nil, ErrLink
	}
	until := time.Now().Add(15 * time.Second)
	if epoch.ValidUntil.Before(until) {
		until = epoch.ValidUntil
	}
	wait, cancel := context.WithDeadline(ctx, until)
	o.waiting = cancel
	o.building = true
	o.mu.Unlock()

	conn, err := open(wait, guard)
	unreachable := errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ETIMEDOUT)
	o.mu.Lock()
	o.waiting = nil
	o.building = false
	now := time.Now()
	currentEpoch := o.epoch == epoch && now.Before(epoch.ValidUntil)
	valid := currentEpoch && now.Before(until) && wait.Err() == nil
	// A shorter caller deadline or retirement is no evidence of failure.
	if primary && currentEpoch && ctx.Err() == nil && (unreachable || !now.Before(until)) {
		slot := slices.Index(o.guards.sample, o.snapshot.Relays[guard].Identity)
		o.guards.retry[slot].failed(now)
	}
	o.mu.Unlock()
	cancel()
	if valid && err == nil && conn != nil {
		return conn, nil
	}
	if conn != nil {
		conn.Close()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, ErrLink
}
