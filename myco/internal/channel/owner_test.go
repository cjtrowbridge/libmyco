// Test node-level circuit ownership on dedicated anonymous pipes.
// No circuit or delayed timer may cross directory replacement.
package channel

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

func TestNET003LinkOwner(t *testing.T) {
	identity := makeKey(t)
	peers, hops := endpoints(t, identity)
	s, docs := signedSnapshot(t, hops[:])
	sample := directory.GuardSample{hops[0].Identity}
	var o Owner
	defer o.Retire()
	epoch := o.Install(s, sample)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	check := func(want int) {
		t.Helper()
		i, err := o.Guard(epoch)
		if i != want || (err == nil) != (want >= 0) {
			t.Fatal(i, err, want)
		}
	}
	check(0)
	// A stalled TLS handshake must release its slot and leave the next
	// directory's primary retry status untouched.
	local, remote := net.Pipe()
	defer remote.Close()
	done := make(chan error, 1)
	go func(old *directory.Consensus) {
		_, err := o.Build(ctx, local, old, 0, 2, docs)
		done <- err
	}(epoch)
	remote.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	_, err := io.ReadFull(remote, b[:])
	if err != nil {
		t.Fatal(err)
	}
	check(-1)
	old := epoch
	s.Digest[0]++
	epoch = o.Install(s, sample)
	if <-done != ErrLink || old == epoch {
		t.Fatal("stale build")
	}
	o.expire(old)
	check(0)
	denied := func(stale *directory.Consensus) {
		t.Helper()
		a, b := net.Pipe()
		defer b.Close()
		c, err := o.Build(ctx, a, stale, 0, 2, docs)
		if err != ErrLink || c != nil {
			t.Fatal("unexpected circuit", err)
		}
		b.SetReadDeadline(time.Now().Add(time.Second))
		_, err = b.Read(make([]byte, 1))
		if err != io.EOF {
			t.Fatal("leaked stream", err)
		}
	}
	denied(old)
	leaf := makeLeaf(t)
	data := greeting(proof(t, identity, leaf.Certificate[0]))
	open := func() (*Circuit, net.Conn) {
		t.Helper()
		a, b := net.Pipe()
		t.Cleanup(func() {
			b.Close()
		})
		go func() {
			done <- server(b, leaf, data, func(conn *tls.Conn) error {
				return simulate(conn, peers, "success", nil, nil)
			})
		}()
		c, err := o.Build(ctx, a, epoch, 0, 2, docs)
		if err != nil || <-done != nil {
			t.Fatal("failed setup", err)
		}
		return c, b
	}
	var first *Circuit
	var last net.Conn
	for i := range maxLinks {
		c, b := open()
		if i == 0 {
			first = c
		}
		last = b
	}
	check(-1)
	denied(epoch)
	first.Close()
	check(0)
	if o.Install(s, sample) != epoch {
		t.Fatal("same snapshot retired")
	}
	o.Retire()
	check(-1)
	last.SetReadDeadline(time.Now().Add(time.Second))
	_, err = last.Read(b[:])
	if err != io.EOF {
		t.Fatal("established link survived", err)
	}
	epoch = o.Install(s, sample)
	check(0)
}

func TestNET003LinkExpiry(t *testing.T) {
	_, hops := endpoints(t, makeKey(t))
	s, docs := signedSnapshot(t, hops[:])
	s.ValidUntil = time.Now().Add(250 * time.Millisecond)
	var o Owner
	defer o.Retire()
	epoch := o.Install(s, directory.GuardSample{hops[0].Identity})
	a, b := net.Pipe()
	defer b.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	_, err := o.Build(ctx, a, epoch, 0, 2, docs)
	if err != ErrLink || ctx.Err() != nil || time.Now().Before(s.ValidUntil) {
		t.Fatal("expiry", err)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.links != nil || o.epoch != nil || o.expiry != nil {
		t.Fatal("link survived expiry")
	}
}

func TestNET003PendingSource(t *testing.T) {
	f := publicationLab(t)
	reject := func(context.Context, int) (net.Conn, error) {
		t.Fatal("unapproved acquisition")
		return nil, ErrLink
	}
	ctx := t.Context()
	_, err := f.owner.Acquire(ctx, f.epoch, 1, reject)
	if err != ErrLink {
		t.Fatal("changed primary")
	}
	for _, mode := range []string{"cancel", "replace", "retire", "expire"} {
		s := f.Snapshot
		if mode == "expire" {
			s.ValidUntil = time.Now().Add(500 * time.Millisecond)
			s.Digest[1]++
		}
		epoch := f.owner.Install(s, directory.GuardSample{s.Relays[0].Identity})
		trial, cancel := context.WithCancel(ctx)
		entered := make(chan struct{})
		done := make(chan error, 1)
		a, b := net.Pipe()
		defer b.Close()
		go func() {
			_, err := f.owner.Acquire(trial, epoch, 0, func(wait context.Context, guard int) (net.Conn, error) {
				close(entered)
				<-wait.Done()
				return a, nil
			})
			done <- err
		}()
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("missing acquisition", mode)
		}
		_, err = f.owner.Acquire(ctx, epoch, 0, reject)
		if err != ErrLink {
			t.Fatal("concurrent request", mode)
		}
		switch mode {
		case "cancel":
			cancel()
		case "replace":
			s.Digest[0]++
			f.owner.Install(s, directory.GuardSample{s.Relays[0].Identity})
		case "retire":
			f.owner.Retire()
		}
		select {
		case result := <-done:
			if result == nil || a.SetDeadline(time.Now()) == nil {
				t.Fatal("late connection", mode)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("blocked source", mode)
		}
		cancel()
	}
}
