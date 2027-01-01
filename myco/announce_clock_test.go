//go:build go1.25

// Stall a private Tox announcement path. Cancellation must release the
// query reservation even when a second request was never sent.
package myco

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestNET003ReturnKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		n := testNode(t, t.TempDir())
		key := randomKey()
		a, err := n.CreateToxIdentity(ctx, key)
		requireOK(t, err)
		b := toxAddress(public([32]byte(randomKey())), [4]byte{})
		requireOK(t, n.SetContact(ctx, a, b, Approved))
		id, err := toxKey(a)
		requireOK(t, err)
		for _, mode := range []string{"timeout", "suspend", "lock", "close"} {
			c := n.chats[id]
			calls := 0
			start := time.Now()
			paths := directoryPair(t, id, "", &calls)
			paths.query = func(wait context.Context, _ int, _ []byte) ([]byte, error) {
				calls++
				switch mode {
				case "suspend":
					requireOK(t, n.SetSuspended(ctx, true))
					requireOK(t, n.SetSuspended(ctx, false))
				case "lock":
					requireOK(t, n.LockToxIdentity(a))
					requireOK(t, n.LoadToxIdentity(ctx, a, key))
				case "close":
					requireOK(t, n.Close())
				}
				<-wait.Done()
				return nil, wait.Err()
			}
			result, err := n.returnKey(ctx, a, b, paths, true)
			if err == nil || result != [32]byte{} || calls != 1 || c.queryCancel != nil {
				t.Fatal("pending registration retained", mode)
			}
			if mode == "timeout" && time.Since(start) != 15*time.Second || mode != "timeout" && time.Now() != start {
				t.Fatal("unexpected wait", mode, time.Since(start))
			}
		}
	})
}
