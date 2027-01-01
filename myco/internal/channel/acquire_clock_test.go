//go:build go1.25

// The 15-second internal stream timeout can defer a primary.
// An earlier caller deadline and an independent seed timeout cannot.
package channel

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestNET003GuardOpenClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := publicationLab(t)
		ctx := t.Context()
		stall := func(wait context.Context, _ int) (net.Conn, error) {
			<-wait.Done()
			return nil, wait.Err()
		}
		short, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		_, err := f.owner.Acquire(short, f.epoch, 0, stall)
		if err != context.DeadlineExceeded {
			t.Fatal(err)
		}
		_, err = f.owner.acquire(ctx, f.epoch, 0, stall, false)
		if err != ErrLink {
			t.Fatal("seed timeout")
		}
		start := time.Now()
		_, err = f.owner.Acquire(ctx, f.epoch, 0, stall)
		if err != ErrLink || time.Since(start) != 15*time.Second {
			t.Fatal("guard timeout")
		}
		_, err = f.owner.Guard(f.epoch)
		if err == nil {
			t.Fatal("guard immediately reused")
		}
		time.Sleep(10 * time.Minute)
		index, err := f.owner.Guard(f.epoch)
		if err != nil || index != 0 {
			t.Fatal("guard did not recover", err)
		}
	})
}
