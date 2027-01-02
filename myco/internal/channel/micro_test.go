// Check atomic microdescriptor acquisition on a dedicated guard circuit.
// An incomplete, redirected or substituted batch never enters the cache.
package channel

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

func TestNET001Microdescriptors(t *testing.T) {
	f := publicationLab(t)
	guard, err := f.Snapshot.GuardHop(time.Now(), 0, f.docs)
	if err != nil {
		t.Fatal(err)
	}
	hops := make([]directory.Hop, 132)
	hops[0] = guard
	page := make([]int, 128)
	for i := 1; i < len(hops); i++ {
		h := guard
		h.Identity[0] = byte(i + 1)
		h.Ntor[0] ^= byte(i)
		h.Ed25519[0] ^= byte(i)
		hops[i] = h
		if i <= len(page) {
			page[i-1] = i
		}
	}
	f.Snapshot, f.Docs = torlab.SnapshotFixture(t, hops, nil)
	f.docs = f.Docs
	f.epoch = f.owner.Install(f.Snapshot, directory.GuardSample{guard.Identity})
	primary := f.Snapshot.Relays[0].Descriptor
	cached := map[[32]byte][]byte{primary: f.docs[primary]}
	_, err = f.owner.Descriptors(f.epoch, nil)
	if err != ErrLink {
		t.Fatal("missing primary")
	}
	_, err = f.owner.Descriptors(f.epoch, map[[32]byte][]byte{primary: []byte("corrupt")})
	if err != ErrLink {
		t.Fatal("invalid cache")
	}
	d, err := f.owner.Descriptors(f.epoch, cached)
	if err != nil {
		t.Fatal(err)
	}
	indices := []int{129, 130, 131}
	ctx := t.Context()
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	_, err = d.Step(stopped, nil)
	if err != ErrLink {
		t.Fatal("canceled")
	}
	first, err := d.Step(ctx, func(ctx context.Context, guard int) (net.Conn, error) {
		return f.Stream(t, guard, f.Micro(page, "ok")), nil
	})
	if first != nil || err != nil || len(d.docs) != 129 || len(d.missing) != 3 {
		t.Fatal("unexpected first page", err)
	}
	balance := d.left
	d.left = 1
	over, err := d.Step(ctx, func(ctx context.Context, guard int) (net.Conn, error) {
		return f.Stream(t, guard, f.Micro(indices, "ok")), nil
	})
	if err != ErrLink || over != nil || d.left != 1 || len(d.docs) != 129 {
		t.Fatal("exceeded cache budget")
	}
	d.left = balance
	for _, mode := range []string{"missing", "wrong", "extra", "redirect", "pause", "refuse", "ok"} {
		docs, err := d.Step(ctx, func(ctx context.Context, guard int) (net.Conn, error) {
			if mode == "pause" {
				return nil, ErrLink
			}
			if mode == "refuse" {
				return f.Stream(t, guard, func(p *terminal) error {
					p.Stream = 1
					_, err := p.Read(13)
					if err != nil {
						return err
					}
					return p.Send(3, []byte{6})
				}), nil
			}
			return f.Stream(t, guard, f.Micro(indices, mode)), nil
		})
		if mode != "ok" {
			if err == nil || docs != nil || len(d.docs) != 129 || len(d.missing) != 3 {
				t.Fatal(mode, "partial commit")
			}
			continue
		}
		if err != nil || len(docs) != 132 || len(cached) != 1 {
			t.Fatal(mode, err)
		}
		for key, value := range f.docs {
			if !bytes.Equal(docs[key], value) {
				t.Fatal("changed bytes")
			}
		}
	}
	docs, err := d.Step(ctx, nil)
	if err != nil || len(docs) != 132 {
		t.Fatal("unneeded fetch")
	}
	f.owner.Retire()
	docs, err = d.Step(ctx, nil)
	if err == nil || docs != nil {
		t.Fatal("retired cache")
	}
	_, err = f.owner.Descriptors(f.epoch, cached)
	if err == nil {
		t.Fatal("retired epoch")
	}
}
