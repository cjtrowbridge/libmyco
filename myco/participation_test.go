// Exercise shutdown, invalidation and local control through suspension.
// No client traffic can resume from a pre-suspension session handle.
package myco

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestDSC003Suspend(t *testing.T) {
	ctx := t.Context()
	x, y, a, b := sessionPair(t)
	exchange(t, x, y)
	n := x.node
	peer, err := y.node.ToxDHTKey(ctx, b)
	requireOK(t, err)
	hints := []Introduction{{"ipfs", onionAddress([32]byte{7}), 4001, AccountID{2}.Name(), time.Now().Unix() + 600}}
	requireOK(t, n.SetPublicIntroductions(ctx, hints))
	requireOK(t, n.SetRoutingPeers(ctx, hints))
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if n.SetSuspended(stopped, true) != context.Canceled {
		t.Fatal("ignored cancellation")
	}
	p, err := n.Participation(ctx)
	if err != nil || p != (Participation{Introductions: 1, Referrals: 1}) {
		t.Fatal(p, err)
	}
	for range 2 {
		requireOK(t, n.SetSuspended(ctx, true))
	}
	p, err = n.Participation(ctx)
	if err != nil || p != (Participation{Suspended: true}) {
		t.Fatal(p, err)
	}
	_, err = x.Handshake(ctx, nil)
	if err != ErrSession {
		t.Fatal("session survived")
	}
	_, openErr := n.OpenToxSession(ctx, a, b, peer, true)
	_, readErr := n.PublicDocument(ctx, "GET", "/peers")
	_, replyErr := n.RoutingReply(ctx, nil)
	_, mailErr := n.HeldMail(ctx, false)
	_, shareErr := n.SharedPublication(ctx, "")
	for _, err := range []error{openErr, readErr, replyErr, mailErr, shareErr, n.HoldMail(ctx, nil, time.Time{}), n.SetRoutingPeers(ctx, hints), n.SetPublicIntroductions(ctx, hints), n.RememberProvider(ctx, "", "", Advertisement{})} {
		if err != ErrSuspended {
			t.Fatal(err)
		}
	}
	requireOK(t, n.SetRoutingPeers(ctx, nil))
	requireOK(t, n.SetPublicIntroductions(ctx, nil))
	requireOK(t, n.ForgetProvider(ctx, "", ""))
	_, err = n.HeldMail(ctx, true)
	requireOK(t, err)
	requireOK(t, n.SetSuspended(ctx, false))
	p, err = n.Participation(ctx)
	if err != nil || p != (Participation{}) {
		t.Fatal("stale routes")
	}
	_, err = n.OpenToxSession(ctx, a, b, peer, true)
	requireOK(t, err)
	_, err = x.Handshake(ctx, nil)
	if err != ErrSession {
		t.Fatal("resurrected handle")
	}
}

func TestNET003SuspendRace(t *testing.T) {
	n := testNode(t, t.TempDir())
	ctx := t.Context()
	var wg, ready sync.WaitGroup
	ready.Add(12)
	for i := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 20 {
				if j == 10 {
					ready.Done()
				}
				err := n.SetSuspended(ctx, i%2 == 0)
				if err != nil && err != ErrClosed {
					t.Error(err)
				}
				_, err = n.PublicDocument(ctx, "GET", "/peers")
				if err != nil && err != ErrClosed && err != ErrSuspended {
					t.Error(err)
				}
			}
		}()
	}
	ready.Wait()
	requireOK(t, n.Close())
	wg.Wait()
	_, err := n.Participation(ctx)
	if err != ErrClosed || n.SetSuspended(ctx, false) != ErrClosed {
		t.Fatal("reopened closed node")
	}
}
