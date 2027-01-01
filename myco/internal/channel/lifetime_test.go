// Exercise registration, sixteen successful uploads and two idle slots.
// Report combined test and synthetic peer costs separately from the app.
package channel

import (
	"context"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

func descriptorCount(t *testing.T) int {
	t.Helper()
	files, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(files)
}

func residentKiB(t *testing.T) int {
	t.Helper()
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		t.Fatal(err)
	}
	count, err := strconv.Atoi(strings.Fields(string(data))[1])
	if err != nil {
		t.Fatal(err)
	}
	return count * os.Getpagesize() / 1024
}

func idleService(t *testing.T, f *publishFixture, retire bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	started := time.Now()
	f.epoch = f.owner.Install(f.Snapshot, directory.GuardSample{f.Snapshot.Relays[0].Identity})
	pair := [2]*Circuit{f.register(t, ctx, 2), f.register(t, ctx, 3)}
	p, err := f.owner.Publication(f.epoch, f.docs, makeKey(t), [2]uint64{1, 1}, pair)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	posted := 0
	_, err = p.Dispatch(ctx, f.docs, func(context.Context, int) (net.Conn, error) {
		if posted >= 16 {
			return nil, ErrLink
		}
		slot := p.periods[posted/8]
		index := slot.targets[posted%8].Index()
		posted++
		return f.Stream(t, index, verifyPost(slot.doc, false)), nil
	})
	if err != nil || posted != 16 {
		t.Fatal("publication failed", err)
	}
	tick := make(chan time.Time)
	done := make(chan error, 1)
	var opened atomic.Int32
	open := func(context.Context, int) (net.Conn, error) {
		opened.Add(1)
		return f.Stream(t, -1, nil), nil
	}
	lookup := func(context.Context, string) ([]byte, bool) {
		t.Error("no incoming request")
		return nil, false
	}
	go func() {
		done <- f.owner.serveSlots(ctx, p, f.docs, open, Resources{Document: lookup}, tick)
	}()
	for i := range 3 {
		select {
		case tick <- time.Now():
		case err := <-done:
			t.Fatal("premature shutdown", err)
		case <-ctx.Done():
			t.Fatal("worker stalled")
		}
		if i == 0 {
			ready := time.Since(started)
			time.Sleep(40 * time.Millisecond)
			t.Logf("ready %v, RSS %d KiB, goroutines %d", ready, residentKiB(t), runtime.NumGoroutine())
		}
		f.owner.mu.Lock()
		links := len(f.owner.links)
		f.owner.mu.Unlock()
		if opened.Load() != 2 || links != 4 {
			t.Fatal("idle acquisition or unexpected link budget", opened.Load(), links)
		}
	}
	stop := time.Now()
	if retire {
		f.owner.Retire()
	} else {
		cancel()
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("worker lost cancellation")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown stalled")
	}
	p.Close()
	f.owner.Retire()
	f.owner.mu.Lock()
	defer f.owner.mu.Unlock()
	if len(f.owner.links) != 0 || f.owner.building || f.owner.waiting != nil || f.owner.expiry != nil || f.owner.epoch != nil {
		t.Fatal("outstanding work")
	}
	t.Logf("shutdown %v", time.Since(stop))
}

func TestRES002DocumentLifetime(t *testing.T) {
	f := publicationLab(t)
	f.owner.Retire()
	t.Run("warm", func(t *testing.T) {
		idleService(t, f, false)
	})
	before, workers := descriptorCount(t), runtime.NumGoroutine()
	for cycle := range 4 {
		t.Run(strconv.Itoa(cycle), func(t *testing.T) {
			idleService(t, f, cycle%2 == 0)
		})
		end := time.Now().Add(time.Second)
		for runtime.NumGoroutine() > workers && time.Now().Before(end) {
			time.Sleep(time.Millisecond)
		}
		files, after := descriptorCount(t), runtime.NumGoroutine()
		if files > before || after > workers {
			t.Fatal("unsettled resources", before, files, workers, after)
		}
		t.Logf("settled descriptors %d, goroutines %d", files, after)
	}
}
