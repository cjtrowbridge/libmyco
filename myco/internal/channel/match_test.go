// Reject untrusted rendezvous requests before any extension cell.
// The synthetic guard fails the test on even one extra plaintext byte.
package channel

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

func TestNET002ServiceMatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	f := publicationLab(t)
	requests := make(chan []byte, 1)
	conn := f.Stream(t, 2, func(p *terminal) error {
		_, err := p.Read(32)
		if err != nil {
			return err
		}
		err = p.Send(38, []byte{0})
		if err != nil {
			return err
		}
		for {
			select {
			case raw := <-requests:
				err = p.Send(35, raw)
				if err != nil {
					return err
				}
			case <-ctx.Done():
				return nil
			}
		}
	})
	c, err := f.owner.Build(ctx, conn, f.epoch, 0, 2, f.docs)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Register(ctx)
	if err != nil {
		t.Fatal(err)
	}
	intros := [2]*Circuit{c, f.register(t, ctx, 3)}
	batch, err := f.owner.Publication(f.epoch, f.docs, makeKey(t), [2]uint64{1, 2}, intros)
	if err != nil {
		t.Fatal(err)
	}
	defer batch.Close()
	service := batch.periods[0].service
	relay := func(index int) directory.Hop {
		path, err := f.Snapshot.PathTo(time.Now(), directory.GuardSample{f.Snapshot.Relays[0].Identity}, 0, index, f.docs)
		if err != nil {
			t.Fatal(err)
		}
		hops, err := path.Hops(time.Now())
		if err != nil {
			t.Fatal(err)
		}
		rp := hops[2]
		rp.Rendezvous = true
		return rp
	}
	for _, mode := range []string{"unknown", "endpoint", "key", "intro", "protocol", "mac", "replay", "canceled"} {
		rp := relay(4)
		switch mode {
		case "unknown":
			rp.Identity[0] = 99
		case "endpoint":
			rp.Endpoint = relay(5).Endpoint
		case "key":
			rp.Ntor = relay(5).Ntor
		case "intro":
			rp = relay(3)
		case "protocol":
			rp = relay(6)
		}
		_, raw, err := Introduce(service.Offer(), rp, [20]byte{7})
		if err != nil {
			t.Fatal(err)
		}
		if mode == "replay" {
			_, _, err = service.Accept(raw, rp)
			if err != nil {
				t.Fatal(err)
			}
		}
		if mode == "mac" {
			raw[len(raw)-1] ^= 1
		}
		guard, err := f.owner.Prepare(ctx, f.Stream(t, -1, nil), f.epoch, 0, f.docs)
		if err != nil {
			t.Fatal(err)
		}
		trial, stop := context.WithCancel(ctx)
		if mode == "canceled" {
			stop()
		} else {
			requests <- raw
		}
		err = f.owner.Join(trial, batch, 0, guard, f.docs)
		stop()
		if err == nil || len(guard.layers) != 1 || f.owner.Join(ctx, batch, 0, guard, f.docs) != ErrLink {
			t.Fatal(mode, "extended or reused guard")
		}
		guard.Close()
	}
	if len(service.seen) != 1 {
		t.Fatal("unverified request consumed replay capacity")
	}
}

func TestNET003GuardPreparation(t *testing.T) {
	f := publicationLab(t)
	for _, mode := range []string{"wrong", "missing", "offline"} {
		a, b := net.Pipe()
		b.Close()
		index := 0
		docs := f.docs
		switch mode {
		case "wrong":
			index = 1
		case "missing":
			docs = nil
		}
		c, err := f.owner.Prepare(t.Context(), a, f.epoch, index, docs)
		if err == nil || c != nil || a.SetDeadline(time.Now()) == nil {
			t.Fatal(mode)
		}
	}
	_, err := f.owner.Guard(f.epoch)
	if err != directory.ErrGuards {
		t.Fatal("missing retry delay", err)
	}
}
