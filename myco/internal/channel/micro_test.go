// Check atomic microdescriptor acquisition on a dedicated guard circuit.
// An incomplete, redirected or substituted batch never enters the cache.
package channel

import (
	"bytes"
	"context"
	"net"
	"testing"
)

func TestNET001Microdescriptors(t *testing.T) {
	f := publicationLab(t)
	primary := f.Snapshot.Relays[0].Descriptor
	cached := map[[32]byte][]byte{primary: f.docs[primary]}
	_, err := f.owner.Descriptors(f.epoch, nil)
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
	indices := []int{9, 10, 11}
	ctx := t.Context()
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	_, err = d.Step(stopped, nil)
	if err != ErrLink {
		t.Fatal("canceled")
	}
	first, err := d.Step(ctx, func(ctx context.Context, guard int) (net.Conn, error) {
		return f.Stream(t, guard, f.Micro([]int{1, 2, 3, 4, 5, 6, 7, 8}, "ok")), nil
	})
	if first != nil || err != nil || len(d.docs) != 9 || len(d.missing) != 3 {
		t.Fatal("unexpected first page", err)
	}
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
			if err == nil || docs != nil || len(d.docs) != 9 || len(d.missing) != 3 {
				t.Fatal(mode, "partial commit")
			}
			continue
		}
		if err != nil || len(docs) != 12 || len(cached) != 1 {
			t.Fatal(mode, err)
		}
		for key, value := range f.docs {
			if !bytes.Equal(docs[key], value) {
				t.Fatal("changed bytes")
			}
		}
	}
	docs, err := d.Step(ctx, nil)
	if err != nil || len(docs) != 12 {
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
