// Establish an isolated onion client meeting from a pinned service identity.
// Only the current local guard index reaches the private stream source.
package channel

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

type GuardStream func(context.Context, int) (net.Conn, error)

// Contact remembers one authenticated offer across reconnects. Its state
// belongs to one local reader and is discarded when that reader stops.
type Contact struct {
	mu               sync.Mutex
	identity         [32]byte
	period, revision uint64
	digest           [32]byte
}

func (r *Contact) remember(identity [32]byte, number uint64, intro Introduction) error {
	if r.identity != [32]byte{} {
		if r.identity != identity || number < r.period {
			return ErrLink
		}
		if number == r.period && (intro.Revision < r.revision || intro.Revision == r.revision && intro.digest != r.digest) {
			return ErrLink
		}
	}
	r.identity, r.period, r.revision, r.digest = identity, number, intro.Revision, intro.digest
	return nil
}

// Connect runs one local attempt. The caller owns the authenticated circuit
// only after completion. No TCP route is available on failure.
func (o *Owner) Connect(ctx context.Context, epoch *directory.Consensus, docs map[[32]byte][]byte, identity [32]byte, r *Contact, open GuardStream) (*Circuit, [32]byte, error) {
	var empty [32]byte
	if r == nil || !r.mu.TryLock() {
		return nil, empty, ErrLink
	}
	defer r.mu.Unlock()
	if identity == empty || r.identity != empty && r.identity != identity {
		return nil, empty, ErrLink
	}
	o.mu.Lock()
	guard, err := o.guard(epoch)
	s := o.snapshot
	o.mu.Unlock()
	if err != nil {
		return nil, empty, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	target, err := FetchTarget(s, docs, identity, time.Now())
	if err != nil {
		return nil, empty, err
	}
	build := func(index int) (*Circuit, error) {
		err := ctx.Err()
		if err != nil {
			return nil, err
		}
		current, err := o.Guard(epoch)
		if err != nil || current != guard {
			return nil, ErrLink
		}
		conn, err := open(ctx, guard)
		if err != nil {
			return nil, err
		}
		return o.Build(ctx, conn, epoch, guard, index, docs)
	}
	fetch, err := build(target.index)
	if err != nil {
		return nil, empty, err
	}
	intro, err := fetch.Fetch(ctx, target, nil, s, docs)
	fetch.Close()
	if err != nil || r.remember(identity, target.number, intro) != nil {
		return nil, empty, ErrLink
	}
	rp, err := s.Rendezvous(time.Now(), guard, intro.Index, docs)
	if err != nil {
		return nil, empty, err
	}
	client, err := build(rp)
	if err != nil {
		return nil, empty, err
	}
	err = client.meet(ctx, intro, build)
	if err != nil || ctx.Err() != nil || !o.owns(epoch, client) {
		client.Close()
		return nil, empty, ErrLink
	}
	return client, target.period.Subcredential, nil
}

func (c *Circuit) meet(ctx context.Context, intro Introduction, build func(int) (*Circuit, error)) error {
	_, err := c.Reserve(ctx)
	if err != nil {
		return err
	}
	m, raw, err := c.Request(intro.Offer)
	if err != nil {
		return err
	}
	defer clear(m.shared)
	deliver, err := build(intro.Index)
	if err != nil {
		return err
	}
	err = deliver.Deliver(ctx, raw)
	deliver.Close()
	if err != nil {
		return err
	}
	return c.Await(ctx, m)
}
