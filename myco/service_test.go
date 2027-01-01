// Drive the worker with only primary guard streams.
// Determine the terminal from the actual encrypted extension request.
package myco

import (
	"context"
	"net"
	"testing"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

func TestNET001ServiceWorker(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	lab := torlab.New(t)
	n := testNode(t, t.TempDir())
	local := randomKey()
	_, err := n.CreateOnionIdentity(ctx, local)
	requireOK(t, err)
	_, err = n.startService(ctx, local, lab.Docs, nil)
	if err != ErrDirectory {
		t.Fatal(err)
	}
	input := TorDirectory{Authorities: []string{lab.Pin}, Certificates: map[string][]byte{lab.Pin: []byte(lab.Cert)}, Consensus: []byte(lab.Consensus)}
	_, err = n.InitializeTorDirectory(ctx, randomKey(), input)
	requireOK(t, err)
	_, err = n.startService(ctx, randomKey(), lab.Docs, nil)
	if err != ErrCredentials {
		t.Fatal(err)
	}
	_, err = n.startService(ctx, local, nil, nil)
	if err == nil {
		t.Fatal("missing descriptors")
	}
	pause := func(context.Context, int) (net.Conn, error) {
		return nil, torlink.ErrLink
	}
	_, err = n.startService(ctx, local, lab.Docs, pause)
	if err != torlink.ErrLink {
		t.Fatal(err)
	}
	registrations := make(chan byte, 2)
	uploads := make(chan byte, 17)
	delivered := make(chan []byte, 17)
	calls := 0
	open := func(ctx context.Context, index int) (net.Conn, error) {
		if index != 0 || ctx.Err() != nil {
			t.Fatal("unexpected guard")
		}
		calls++
		attempt := calls
		return lab.Stream(t, -1, func(p *torlab.Terminal) error {
			id := p.Hops[2].Hop.Identity[0]
			if attempt <= 2 {
				_, err := p.Read(32)
				if err != nil {
					return err
				}
				registrations <- id
				return p.Send(38, []byte{0})
			}
			uploads <- id
			return receiveDescriptor(delivered, attempt == 3)(p)
		}), nil
	}
	batch, err := n.startService(ctx, local, lab.Docs, open)
	requireOK(t, err)
	defer batch.Close()
	a, b := <-registrations, <-registrations
	if a+b != 7 || a == b {
		t.Fatal(a, b)
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	_, err = batch.Dispatch(stopped, lab.Docs, open)
	if err != context.Canceled || calls != 2 {
		t.Fatal("canceled work", err)
	}
	_, err = batch.Dispatch(ctx, lab.Docs, pause)
	if err != torlink.ErrLink {
		t.Fatal("paused batch", err)
	}
	renew, err := batch.Dispatch(ctx, lab.Docs, open)
	requireOK(t, err)
	if renew.IsZero() || calls != 19 || len(delivered) != 17 {
		t.Fatal("retry budget", calls)
	}
	var failed byte
	for range 2 {
		seen := map[byte]bool{}
		for range 8 {
			id := <-uploads
			if failed == 0 {
				failed = id
			}
			if id < 5 || id > 12 || seen[id] {
				t.Fatal("placement", id)
			}
			seen[id] = true
		}
	}
	if <-uploads != failed {
		t.Fatal("redirected retry")
	}
	batch.Close()
	_, err = batch.Dispatch(ctx, lab.Docs, open)
	if err != torlink.ErrLink || calls != 19 {
		t.Fatal("closed worker", err)
	}
	requireOK(t, n.SetSuspended(ctx, true))
	_, err = n.startService(ctx, local, lab.Docs, open)
	if err != ErrSuspended {
		t.Fatal(err)
	}
}

func TestNET003IntroductionSeparation(t *testing.T) {
	lab := torlab.New(t)
	s := lab.Snapshot
	now := time.Now()
	assertRejected := func(guard int) {
		t.Helper()
		pair, err := s.Introductions(now, guard, lab.Docs)
		if err == nil || pair != [2]int{} {
			t.Fatal("unsafe endpoint pair", pair)
		}
	}
	assertRejected(-1)
	s.Relays[2].MiddleOnly = true
	assertRejected(0)
	s.Relays[2].MiddleOnly = false
	s.Relays[2].Endpoint = s.Relays[3].Endpoint
	assertRejected(0)
	s.Relays[2].Endpoint = s.Relays[0].Endpoint
	assertRejected(0)
	lab.Docs[s.Relays[3].Descriptor] = []byte("damaged")
	assertRejected(0)
}

func TestNET003WorkerCleanup(t *testing.T) {
	lab := torlab.New(t)
	n := testNode(t, t.TempDir())
	ctx := t.Context()
	local := randomKey()
	_, err := n.CreateOnionIdentity(ctx, local)
	requireOK(t, err)
	input := TorDirectory{Authorities: []string{lab.Pin}, Certificates: map[string][]byte{lab.Pin: []byte(lab.Cert)}, Consensus: []byte(lab.Consensus)}
	_, err = n.InitializeTorDirectory(ctx, randomKey(), input)
	requireOK(t, err)
	for _, mode := range []string{"register", "second", "prepare", "build"} {
		var first net.Conn
		open := func(context.Context, int) (net.Conn, error) {
			if mode == "build" {
				a, b := net.Pipe()
				b.Close()
				return a, nil
			}
			if first != nil && mode == "second" {
				return nil, torlink.ErrLink
			}
			if first != nil && mode == "prepare" {
				for _, r := range lab.Snapshot.Relays[4:] {
					delete(lab.Docs, r.Descriptor)
				}
			}
			conn := lab.Stream(t, -1, func(p *torlab.Terminal) error {
				_, err := p.Read(32)
				if err != nil {
					return err
				}
				if mode == "register" {
					return p.Send(38, []byte{1})
				}
				return p.Send(38, []byte{0})
			})
			if first == nil {
				first = conn
			}
			return conn, nil
		}
		batch, err := n.startService(ctx, local, lab.Docs, open)
		if err == nil || batch != nil {
			t.Fatal(mode, "accepted")
		}
		if first != nil && first.SetDeadline(time.Now()) == nil {
			t.Fatal(mode, "left introduction open")
		}
	}
}
