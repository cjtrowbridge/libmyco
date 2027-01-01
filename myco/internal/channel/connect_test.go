// Test revision continuity and interruption of a locally initiated meeting.
// The stream source can observe only the fixed synthetic guard.
package channel

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestSEC001Contact(t *testing.T) {
	var r Contact
	key := [32]byte{1}
	first := Introduction{Revision: 5, digest: [32]byte{3}}
	changed := first
	changed.digest[0]++
	if r.remember(key, 7, first) != nil || r.remember(key, 7, changed) != ErrLink || r.remember(key, 7, first) != nil {
		t.Fatal("conflicting revision")
	}
	if r.remember(key, 6, first) != ErrLink || r.remember([32]byte{2}, 7, first) != ErrLink {
		t.Fatal("wrong period or identity")
	}
	changed.Revision++
	if r.remember(key, 7, changed) != nil || r.remember(key, 7, first) != ErrLink || r.remember(key, 8, first) != nil {
		t.Fatal("rollback or rotation")
	}
}

func TestNET003InterruptedMeeting(t *testing.T) {
	f := publicationLab(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	key := makeKey(t)
	intros := [2]*Circuit{f.register(t, ctx, 2), f.register(t, ctx, 3)}
	batch, err := f.owner.Publication(f.epoch, f.docs, key, [2]uint64{1, 2}, intros)
	if err != nil {
		t.Fatal(err)
	}
	defer batch.Close()
	_, slot, err := f.Snapshot.Periods(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var contact Contact
	for _, mode := range []string{"busy", "cancel", "missing", "bad", "reservation", "delivery", "rejected", "retired"} {
		calls := 0
		var pending net.Conn
		open := func(ctx context.Context, index int) (net.Conn, error) {
			if index != 0 || ctx.Err() != nil {
				t.Fatal("unexpected guard")
			}
			calls++
			switch calls {
			case 1:
				if mode == "missing" {
					return nil, ErrLink
				}
				return f.Stream(t, -1, func(p *terminal) error {
					err := beginDir(p)
					if err != nil {
						return err
					}
					_, err = p.Read(2)
					if err != nil {
						return err
					}
					if mode == "bad" {
						return respond(p, []byte("unverified"))
					}
					return respond(p, batch.periods[slot].doc)
				}), nil
			case 2:
				if mode == "reservation" {
					return nil, ErrLink
				}
				pending = f.Stream(t, -1, func(p *terminal) error {
					_, err := p.Read(33)
					if err != nil {
						return err
					}
					return p.Send(39, nil)
				})
				return pending, nil
			case 3:
				if mode == "delivery" {
					return nil, ErrLink
				}
				return f.Stream(t, -1, func(p *terminal) error {
					_, err := p.Read(34)
					if err != nil {
						return err
					}
					return p.Send(40, []byte{0, 1, 0})
				}), nil
			}
			t.Fatal("excess stream")
			return nil, ErrLink
		}
		trial, stop := context.WithCancel(ctx)
		if mode == "cancel" {
			stop()
		}
		if mode == "busy" {
			contact.mu.Lock()
		}
		if mode == "retired" {
			f.owner.Retire()
		}
		c, expected, err := f.owner.Connect(trial, f.epoch, f.docs, pub(key), &contact, open)
		stop()
		if mode == "busy" {
			contact.mu.Unlock()
		}
		if err == nil || c != nil || expected != [32]byte{} || pending != nil && pending.SetDeadline(time.Now()) == nil {
			t.Fatal("leaked meeting", mode)
		}
		want := map[string]int{"missing": 1, "bad": 1, "reservation": 2, "delivery": 3, "rejected": 3}
		if calls != want[mode] {
			t.Fatal(mode, calls)
		}
	}
}
