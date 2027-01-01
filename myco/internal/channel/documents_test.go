// A rejected introduction must not trigger another stream acquisition.
// Only a local tick replenishes the spent slot. Shutdown joins idle work.
package channel

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestNET003IdleDeadline(t *testing.T) {
	now := time.Now()
	c := Circuit{role: 32, validUntil: now.Add(time.Hour)}
	if c.controlDeadline(now, 0, 35) != c.validUntil {
		t.Fatal("idle cutoff")
	}
	short := now.Add(15 * time.Second)
	if c.controlDeadline(now, 32, 38) != short || c.controlDeadline(now, 0, 37) != short {
		t.Fatal("unbounded handshake")
	}
	c.validUntil = time.Time{}
	if c.controlDeadline(now, 0, 35) != short {
		t.Fatal("missing directory")
	}
}

func TestNET003DocumentWorker(t *testing.T) {
	f := publicationLab(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn := f.Stream(t, 2, func(p *terminal) error {
		_, err := p.Read(32)
		if err != nil {
			return err
		}
		err = p.Send(38, []byte{0})
		if err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		default:
			return p.Send(35, make([]byte, introductionSize))
		}
	})
	first, err := f.owner.Build(ctx, conn, f.epoch, 0, 2, f.docs)
	if err != nil {
		t.Fatal(err)
	}
	_, err = first.Register(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pair := [2]*Circuit{first, f.register(t, ctx, 3)}
	p, err := f.owner.Publication(f.epoch, f.docs, makeKey(t), [2]uint64{1, 2}, pair)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	lookup := func(context.Context, string) ([]byte, bool) {
		t.Error("unauthenticated lookup")
		return nil, false
	}
	if f.owner.ServeDocuments(ctx, p, f.docs, nil, Resources{Document: lookup}) != ErrLink || f.owner.Join(ctx, p, 0, first, f.docs) != ErrLink {
		t.Fatal("unpublished service or reused introduction")
	}
	p.cursor = 1
	foreign := new(Owner)
	if foreign.ServeDocuments(ctx, p, f.docs, nil, Resources{Document: lookup}) != ErrLink || f.owner.Join(ctx, p, -1, first, f.docs) != ErrLink {
		t.Fatal("foreign owner or invalid period")
	}
	failed := func(context.Context, int) (net.Conn, error) {
		return nil, ErrLink
	}
	if f.owner.ServeDocuments(ctx, p, f.docs, failed, Resources{Document: lookup}) != ErrLink {
		t.Fatal("missing guard")
	}
	opened := make(chan int, 4)
	tick := make(chan time.Time)
	count := 0
	open := func(context.Context, int) (net.Conn, error) {
		count++
		opened <- count
		return f.Stream(t, -1, nil), nil
	}
	trial, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() {
		done <- f.owner.serveSlots(trial, p, f.docs, open, Resources{Document: lookup}, tick)
	}()
	for range 2 {
		select {
		case <-opened:
		case <-ctx.Done():
			t.Fatal("no initial preparation")
		}
	}
	// Wait until the rejected request has released its prepared link.
	for {
		f.owner.mu.Lock()
		links, busy := len(f.owner.links), f.owner.building
		f.owner.mu.Unlock()
		if links == 3 && !busy {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("stalled slots")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-opened:
		t.Fatal("message triggered an acquisition")
	case <-time.After(20 * time.Millisecond):
	}
	for {
		select {
		case tick <- time.Now():
		case n := <-opened:
			if n != 3 {
				t.Fatal("excess preparations")
			}
			// The scheduler accepts another tick only after the handshake.
			select {
			case tick <- time.Now():
			case <-ctx.Done():
				t.Fatal("guard preparation incomplete")
			}
			stop()
			select {
			case result := <-done:
				if result == nil {
					t.Fatal("silent cancellation")
				}
			case <-ctx.Done():
				t.Fatal("worker leaked")
			}
			return
		case <-ctx.Done():
			t.Fatal("missing replacement")
		}
	}
}
