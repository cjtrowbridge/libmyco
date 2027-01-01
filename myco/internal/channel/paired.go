// Prepare both guard connections before reading any client introduction.
// The relay can only bind two joined circuits in the current signed period.
package channel

import (
	"context"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/tox"
)

// ServePair runs one ordered, preauthorized Tox transaction. The owner
// supplies the keys. Neither client can request a third connection.
func (p *Publication) ServePair(ctx context.Context, docs map[[32]byte][]byte, open GuardStream, secret [32]byte, peers [2][32]byte, mode tox.Exchange) error {
	defer clear(secret[:])
	if p == nil || p.owner == nil || !p.current() || p.renew.IsZero() || !time.Now().Before(p.renew) || ctx.Err() != nil {
		return ErrLink
	}
	o := p.owner
	o.mu.Lock()
	s := o.snapshot
	o.mu.Unlock()
	_, slot, err := s.Periods(time.Now())
	if err != nil {
		return err
	}
	var paths [2]*Circuit
	for i := range paths {
		guard, err := o.Guard(p.epoch)
		if err != nil {
			return err
		}
		conn, err := o.Acquire(ctx, p.epoch, guard, open)
		if err != nil {
			return err
		}
		c, err := o.Prepare(ctx, conn, p.epoch, guard, docs)
		if err != nil {
			return err
		}
		defer c.Close()
		paths[i] = c
	}
	session, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for _, c := range paths {
		err = o.Join(session, p, slot, c, docs)
		if err != nil {
			return err
		}
	}
	return RelayPair(session, paths[0], paths[1], secret, peers, mode)
}

func (c *Circuit) SendRelay(ctx context.Context, sub, key [32]byte, hello []byte, mode tox.Exchange, step func([]byte) ([]byte, error)) error {
	r, err := plan(LocalPeer{Key: key, Onion: sub, Pinned: true}, chatPort)
	if err != nil {
		return err
	}
	return r.relay(ctx, c, key, hello, mode, step)
}
