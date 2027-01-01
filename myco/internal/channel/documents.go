// Keep at most one prepared document circuit per published period.
// Only the local maintenance clock can replenish consumed preparations.
package channel

import (
	"context"
	"sync"
	"time"
)

// ServeDocuments takes over a serial publication after dispatch. Caller
// closes the publication and schedules any replacement. No onion signing key is
// retained by the worker. Missing receipts do not exclude earlier readers.
func (o *Owner) ServeDocuments(ctx context.Context, p *Publication, docs map[[32]byte][]byte, open GuardStream, local Resources) error {
	if p == nil || p.owner != o || !p.current() || p.cursor == 0 || local.Document == nil && local.Native == nil {
		return ErrLink
	}
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	return o.serveSlots(ctx, p, docs, open, local, ticker.C)
}

func (o *Owner) serveSlots(parent context.Context, p *Publication, docs map[[32]byte][]byte, open GuardStream, local Resources, ticks <-chan time.Time) error {
	end := p.epoch.ValidUntil
	if !p.renew.IsZero() && p.renew.Before(end) {
		end = p.renew
	}
	ctx, cancel := context.WithDeadline(parent, end)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	var active [2]bool
	done := make(chan int, 2)
	for {
		for slot, busy := range active {
			if busy {
				continue
			}
			if !p.current() {
				return ErrLink
			}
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
			active[slot] = true
			workers.Add(1)
			go func() {
				defer workers.Done()
				err := o.Join(ctx, p, slot, c, docs)
				if err == nil {
					_ = c.serve(ctx, local)
				}
				c.Close()
				done <- slot
			}()
		}
	wait:
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case slot := <-done:
				active[slot] = false
				if !p.current() {
					return ErrLink
				}
			case <-ticks:
				break wait
			}
		}
	}
}
