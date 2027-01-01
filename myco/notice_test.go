// Subscribers share one notification until a successful change.
// Register before reading so concurrent commits cannot escape observation.
package myco

import (
	"context"
	"testing"
	"time"
)

func noticeState(t *testing.T, signal <-chan struct{}, want bool) {
	t.Helper()
	select {
	case _, ok := <-signal:
		if !want || ok {
			t.Fatal("unexpected notice")
		}
	default:
		if want {
			t.Fatal("missed notice")
		}
	}
}

func TestAPI002PublicationWatch(t *testing.T) {
	n := testNode(t, t.TempDir())
	ctx := t.Context()
	id, err := n.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	now := time.Now()
	first, err := n.Publish(ctx, id, sampleFeed(), now.Add(time.Hour))
	requireOK(t, err)
	if n.publications != nil {
		t.Fatal("idle allocation")
	}
	notice := n.WatchPublications()
	if notice != n.WatchPublications() || cap(notice) != 0 {
		t.Fatal("unbounded watch")
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	_, err = n.Publish(stopped, id, sampleFeed(), now.Add(time.Hour))
	if err != context.Canceled {
		t.Fatal("canceled write")
	}
	_, err = n.ImportPublication(ctx, first.Name, first.Signed, first.RSS)
	requireOK(t, err)
	noticeState(t, notice, false)
	for range 5 {
		_, err = n.Publish(ctx, id, sampleFeed(), now.Add(time.Hour))
		requireOK(t, err)
	}
	noticeState(t, notice, true)
	prune := n.WatchPublications()
	p, err := n.Resolve(ctx, first.Name)
	requireOK(t, err)
	if p.Sequence != 6 || n.PruneRevision(ctx, p.Name, p.Sequence) != ErrProtected {
		t.Fatal("rescan")
	}
	noticeState(t, prune, false)
	requireOK(t, n.PruneRevision(ctx, first.Name, first.Sequence))
	noticeState(t, prune, true)
	last := n.WatchPublications()
	requireOK(t, n.Close())
	noticeState(t, last, true)
	noticeState(t, n.Done(), true)
	noticeState(t, n.WatchPublications(), true)
}

func TestAPI002NoticeRace(t *testing.T) {
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	id, err := n.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	first, err := n.Publish(ctx, id, sampleFeed(), time.Now().Add(time.Hour))
	requireOK(t, err)
	results := make(chan bool, 24)
	for range cap(results) {
		go func() {
			wake := n.WatchPublications()
			p, err := n.Resolve(ctx, first.Name)
			if err == nil && p.Sequence == 1 {
				select {
				case <-wake:
					p, err = n.Resolve(ctx, first.Name)
				case <-time.After(3 * time.Second):
					results <- false
					return
				}
			}
			results <- err == nil && p.Sequence == 2
		}()
	}
	_, err = n.Publish(ctx, id, sampleFeed(), time.Now().Add(time.Hour))
	requireOK(t, err)
	for range cap(results) {
		if !<-results {
			t.Fatal("missed concurrent update")
		}
	}
}
