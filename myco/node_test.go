// Exercise the external API with memory and disposable directory profiles.
// Linux descriptor counts cover successful and failed opens without a profiler.
package myco_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco"
)

func open(t testing.TB, ctx context.Context, cfg myco.Config) *myco.Node {
	t.Helper()
	n, err := myco.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func shutdown(t testing.TB, n *myco.Node) {
	t.Helper()
	err := n.Close()
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-n.Done():
	default:
		t.Fatal("missing shutdown signal")
	}
}

func TestAPI001ConcurrentClose(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cfg := myco.Config{DataDir: t.TempDir()}
	n := open(t, ctx, cfg)
	cancel()
	select {
	case <-n.Done():
		t.Fatal("setup cancellation closed a running node")
	default:
	}
	results := make(chan error, 16)
	for range cap(results) {
		go func() {
			results <- n.Close()
		}()
	}
	for range cap(results) {
		err := <-results
		if err != nil {
			t.Fatal(err)
		}
	}
	shutdown(t, n)
	shutdown(t, open(t, t.Context(), cfg))
}

func TestAPI001Rejected(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "absent")
	file := filepath.Join(dir, "file")
	err := os.WriteFile(file, []byte("original"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	expired, stop := context.WithDeadline(t.Context(), time.Unix(0, 0))
	defer stop()
	cases := []struct {
		ctx  context.Context
		path string
		want error
	}{
		{ctx, dir, context.Canceled},
		{expired, dir, context.DeadlineExceeded},
		{t.Context(), missing, os.ErrNotExist},
		{t.Context(), file, syscall.ENOTDIR},
	}
	for _, tc := range cases {
		n, err := myco.Open(tc.ctx, myco.Config{DataDir: tc.path})
		if n != nil || !errors.Is(err, tc.want) {
			t.Fatalf("Open returned %v, %v, want nil, %v", n, err, tc.want)
		}
	}
	shutdown(t, open(t, t.Context(), myco.Config{DataDir: dir}))
	data, err := os.ReadFile(file)
	if err != nil || string(data) != "original" {
		t.Fatal("existing profile changed")
	}
	_, err = os.Stat(missing)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing directory created")
	}
}

func descriptors(t *testing.T) int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

func TestRES002RepeatedOwnership(t *testing.T) {
	cfg := myco.Config{DataDir: t.TempDir()}
	ctx := t.Context()
	shutdown(t, open(t, ctx, cfg))
	before := descriptors(t)
	for range 256 {
		owner := open(t, ctx, cfg)
		other, err := myco.Open(ctx, cfg)
		if other != nil || !errors.Is(err, syscall.EWOULDBLOCK) {
			t.Fatalf("unexpected competing open: %v, %v", other, err)
		}
		shutdown(t, owner)
	}
	after := descriptors(t)
	if after > before {
		t.Fatalf("file descriptors grew from %d to %d", before, after)
	}
}

func BenchmarkLifecycle(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		n, err := myco.Open(b.Context(), myco.Config{})
		if err != nil {
			b.Fatal(err)
		}
		err = n.Close()
		if err != nil {
			b.Fatal(err)
		}
	}
}

func TestAPI001Defaults(t *testing.T) {
	var missing context.Context
	bad, err := myco.Open(missing, myco.Config{})
	if err == nil || bad != nil {
		t.Fatal("missing context accepted")
	}
	n := open(t, t.Context(), myco.Config{})
	other := open(t, t.Context(), myco.Config{})
	shutdown(t, n)
	select {
	case <-other.Done():
		t.Fatal("closing one node affected another")
	default:
	}
	shutdown(t, other)
}
