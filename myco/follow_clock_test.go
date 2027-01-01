//go:build go1.25

// Exercise a single local subscription cycle with two published services.
// Time advances only while waiting for local circuit replenishment.
package myco

import (
	"bytes"
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

func TestREP001FollowCycle(t *testing.T) {
	for _, mode := range []string{"update", "withdraw", "expiry", "different", "referral"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				followCycle(t, mode)
			})
		})
	}
}

func followCycle(t *testing.T, mode string) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	lab := torlab.New(t)
	source, router, reader := handoffStore(t, lab), handoffStore(t, lab), handoffStore(t, lab)
	pub, err := source.n.Publish(ctx, source.id, sampleFeed(), time.Now().Add(time.Hour))
	requireOK(t, err)
	name := pub.Name
	requireOK(t, source.n.AllowSharing(ctx, source.id, name, pub.Sequence))
	rounds := 2
	if mode == "referral" {
		requireOK(t, router.n.SetRoutingPeers(ctx, []Introduction{source.contact}))
		rounds = 1
	} else {
		source.register(t, ctx, lab, router, name)
	}
	if mode == "expiry" {
		router.contact.Expires = time.Now().Unix() + 1
	}
	if mode == "withdraw" || mode == "expiry" {
		rounds = 1
	}
	path := followPath{source: source.contact, device: reader.device, docs: reader.docs, contact: new(torlink.Contact)}
	if mode == "different" {
		path.source = router.contact
	}
	run := func() (Publication, error) {
		return reader.n.runFollow(ctx, reader.id, name, path, &router.contact, LookupStep{})
	}
	_, err = run()
	if err != ErrPrivate {
		t.Fatal("unauthorized query", err)
	}
	requireOK(t, reader.n.Follow(ctx, reader.id, name))
	wake := reader.n.WatchPublications()
	routerCtx, stop := context.WithCancel(ctx)
	defer stop()
	route := func(open torlink.GuardStream) error {
		return router.n.runRouting(routerCtx, router.unlock, router.docs, open, router.device, reader.contact.Identity)
	}
	serve := func(open torlink.GuardStream) error {
		return source.n.runBlocks(ctx, source.unlock, source.docs, open, source.device, reader.contact.Identity, name)
	}
	use := func(query torlink.GuardStream, _ <-chan struct{}) {
		start := time.Now()
		path.open = query
		if mode == "update" {
			serviceTrial(t, ctx, lab, source.n, source.contact.Onion, 2, serve, func(fetch torlink.GuardStream, _ <-chan struct{}) {
				calls := 0
				path.open = func(ctx context.Context, i int) (net.Conn, error) {
					calls++
					if calls <= 6 {
						return query(ctx, i)
					}
					stop()
					return fetch(ctx, i)
				}
				got, err := run()
				requireOK(t, err)
				if calls != 12 || time.Since(start) != 30*time.Second || !bytes.Equal(got.Signed, pub.Signed) || !bytes.Equal(got.RSS, pub.RSS) {
					t.Fatal("integrated transfer", calls, time.Since(start))
				}
			})
			return
		}
		expected := ErrIntroduction
		if mode == "withdraw" {
			expected = context.Canceled
			go func() {
				time.Sleep(time.Second)
				err := reader.n.Unfollow(ctx, reader.id, name)
				if err != nil {
					t.Error(err)
				}
			}()
		} else if mode == "expiry" {
			expected = context.DeadlineExceeded
		} else if mode == "referral" {
			expected = ErrRouting
		}
		got, err := run()
		if mode == "expiry" && time.Since(start) != time.Second {
			t.Fatal("late router timeout")
		}
		if err != expected || got.Signed != nil {
			t.Fatal("unapproved path", err)
		}
	}
	scheduledTrial(t, ctx, lab, stop, router.contact.Onion, rounds, route, use)
	noticeState(t, wake, mode == "update")
	if reader.n.update != nil {
		t.Fatal("job retained")
	}
}
