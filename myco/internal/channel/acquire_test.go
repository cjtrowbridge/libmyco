// Classify source failures before TLS and pin retry state to guard identity.
// Return only fixed transport errors and close partial and late connections.
package channel

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

func refused() error {
	return &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 8), Port: 9001}, Err: syscall.ECONNREFUSED}
}

func TestNET003SeedErrors(t *testing.T) {
	_, hops := endpoints(t, makeKey(t))
	for _, mode := range []string{"missing", "partial", "canceled", "before"} {
		ctx, cancel := context.WithCancel(t.Context())
		a, b := net.Pipe()
		defer b.Close()
		defer a.Close()
		if mode == "before" {
			cancel()
		}
		seed := DirectorySeed{Hop: hops[0], Stream: func(context.Context) (net.Conn, error) {
			switch mode {
			case "missing":
				return nil, nil
			case "partial":
				return a, refused()
			case "canceled":
				cancel()
				return a, nil
			default:
				t.Fatal("canceled source called")
				return nil, nil
			}
		}}
		doc, certs, err := seed.Initial(ctx, nil)
		expected := ErrLink
		if ctx.Err() != nil {
			expected = ctx.Err()
		}
		cancel()
		if doc != nil || certs != nil || err != expected {
			t.Fatal("unsanitized seed result", mode)
		}
		if (mode == "partial" || mode == "canceled") && a.SetDeadline(time.Time{}) == nil {
			t.Fatal("leaked seed stream")
		}
	}
}

func TestNET003GuardRefusal(t *testing.T) {
	_, hops := endpoints(t, makeKey(t))
	snap, _ := signedSnapshot(t, hops[:])
	var owner Owner
	defer owner.Retire()
	epoch := owner.Install(snap, directory.GuardSample{hops[0].Identity, hops[1].Identity, hops[2].Identity})
	check := func(want int) {
		t.Helper()
		index, err := owner.Guard(epoch)
		if index != want || (err == nil) != (want >= 0) {
			t.Fatal("primary", want, index, err)
		}
	}
	ctx := t.Context()
	check(0)
	open := func(context.Context, int) (net.Conn, error) {
		return nil, refused()
	}
	_, err := owner.acquire(ctx, epoch, 0, open, false)
	if err != ErrLink {
		t.Fatal("seed detail leaked")
	}
	check(0)
	_, err = owner.Acquire(ctx, epoch, 0, func(context.Context, int) (net.Conn, error) {
		return nil, syscall.EMFILE
	})
	if err != ErrLink {
		t.Fatal("local error leaked")
	}
	check(0)
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	_, err = owner.Acquire(canceled, epoch, 0, func(context.Context, int) (net.Conn, error) {
		cancel()
		return nil, refused()
	})
	if err != context.Canceled {
		t.Fatal("ignored cancellation")
	}
	check(0)
	a, b := net.Pipe()
	defer b.Close()
	_, err = owner.Acquire(ctx, epoch, 0, func(context.Context, int) (net.Conn, error) {
		return a, refused()
	})
	if err != ErrLink || a.SetDeadline(time.Time{}) == nil {
		t.Fatal("partial guard result")
	}
	check(1)
	_, err = owner.Acquire(ctx, epoch, 1, func(context.Context, int) (net.Conn, error) {
		return nil, syscall.ETIMEDOUT
	})
	if err != ErrLink {
		t.Fatal("timeout detail leaked")
	}
	check(2)
	_, err = owner.Acquire(ctx, epoch, 2, open)
	if err != ErrLink {
		t.Fatal("refusal detail leaked")
	}
	check(-1)
}
