//go:build go1.25

// Restore a partitioned reader after the original publisher and starter stop.
// Reconcile through a separately authorized replica before testing rollback.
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

func (h *handoffNode) reopen(t *testing.T, ctx context.Context, lab *torlab.Lab) {
	t.Helper()
	h.n = testNode(t, h.root)
	requireOK(t, h.n.LoadAccount(ctx, h.id, h.credential))
	h.docs = installTrialDirectory(t, ctx, lab, h.n, h.guard, false)
	peer, err := h.n.IPFSPeerID(ctx, h.device)
	requireOK(t, err)
	onion, err := h.n.OnionAddress(ctx, h.onion)
	requireOK(t, err)
	if h.contact.Identity != peer || h.contact.Onion != onion {
		t.Fatal("changed device")
	}
}

func (r handoffNode) locate(t *testing.T, ctx context.Context, lab *torlab.Lab, source handoffNode, p Publication) LookupStep {
	t.Helper()
	router := handoffStore(t, lab)
	requireOK(t, source.n.AllowSharing(ctx, source.id, p.Name, p.Sequence))
	source.register(t, ctx, lab, router, p.Name)
	result := r.discover(t, ctx, lab, router, p.Name)
	requireOK(t, router.n.Close())
	if result.Record != p.Record || !bytes.Equal(result.Signed, p.Signed) {
		t.Fatal("different signed target")
	}
	return result
}

func TestREP003PartitionRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
		defer cancel()
		start := time.Now()
		lab := torlab.New(t)
		publisher, reader := handoffStore(t, lab), handoffStore(t, lab)
		feed := sampleFeed()
		old, err := publisher.n.Publish(ctx, publisher.id, feed, start.Add(2*time.Minute))
		requireOK(t, err)
		name := old.Name
		requireOK(t, reader.n.Follow(ctx, reader.id, name))
		stale := reader.locate(t, ctx, lab, publisher, old)
		reader.receive(t, ctx, lab, publisher, name, stale)
		requireOK(t, reader.n.Pin(ctx, reader.id, name, old.Sequence))
		requireOK(t, reader.n.AllowSharing(ctx, reader.id, name, old.Sequence))
		requireOK(t, reader.n.Close())
		requireOK(t, publisher.n.Close())

		publisher.reopen(t, ctx, lab)
		feed.Title = "After withdrawal"
		update, err := publisher.n.Publish(ctx, publisher.id, feed, start.Add(2*time.Minute))
		requireOK(t, err)
		if update.Name != name || update.Root == old.Root || update.Sequence != old.Sequence+1 {
			t.Fatal("invalid replacement")
		}
		replica := handoffStore(t, lab)
		requireOK(t, replica.n.Follow(ctx, replica.id, name))
		live := replica.locate(t, ctx, lab, publisher, update)
		replica.receive(t, ctx, lab, publisher, name, live)
		requireOK(t, publisher.n.Close())

		reader.reopen(t, ctx, lab)
		watch := reader.n.WatchPublications()
		found := reader.locate(t, ctx, lab, replica, update)
		attempts := 0
		unavailable := func(context.Context, int) (net.Conn, error) {
			attempts++
			return nil, torlink.ErrLink
		}
		trySync := func(result LookupStep, source handoffNode) error {
			_, err := reader.n.syncFollow(ctx, reader.id, name, result, source.contact, reader.device, new(torlink.Contact), reader.docs, unavailable)
			return err
		}
		if trySync(found, replica) != torlink.ErrLink || attempts != 1 {
			t.Fatal("unexpected fallback")
		}
		noticeState(t, watch, false)
		checkRecovery(t, ctx, reader, old, old)
		reader.receive(t, ctx, lab, replica, name, found)
		requireOK(t, replica.n.Close())
		noticeState(t, watch, true)
		requireOK(t, reader.n.Close())

		reader.reopen(t, ctx, lab)
		watch = reader.n.WatchPublications()
		if trySync(stale, publisher) != ErrRollback || attempts != 1 {
			t.Fatal("rollback or stale provider contacted")
		}
		requireOK(t, trySync(found, replica))
		noticeState(t, watch, false)
		if attempts != 1 || time.Since(start) != 90*time.Second {
			t.Fatal("duplicate transfer or unexpected schedule", attempts, time.Since(start))
		}
		checkRecovery(t, ctx, reader, old, update)
		time.Sleep(31 * time.Second)
		if trySync(found, replica) != ErrExpired || attempts != 1 {
			t.Fatal("expired record used")
		}
		noticeState(t, watch, false)
		requireOK(t, reader.n.SetSuspended(ctx, true))
		checkRecovery(t, ctx, reader, old, update)
	})
}

func checkRecovery(t *testing.T, ctx context.Context, reader handoffNode, old, current Publication) {
	t.Helper()
	status, err := reader.n.Retention(ctx, reader.id, old.Name, old.Sequence)
	requireOK(t, err)
	if !status.Following || !status.Pinned || status.Sharing || status.Latest != current.Sequence {
		t.Fatal("retention or consent changed", status)
	}
	archived, err := reader.n.Revision(ctx, old.Name, old.Sequence)
	requireOK(t, err)
	latest, err := reader.n.Resolve(ctx, old.Name)
	requireOK(t, err)
	if latest.Archived != (!time.Now().Before(current.Expires)) || archived.Archived != (!time.Now().Before(old.Expires)) {
		t.Fatal("archive status")
	}
	if !bytes.Equal(archived.RSS, old.RSS) || !bytes.Equal(latest.Signed, current.Signed) || !bytes.Equal(latest.RSS, current.RSS) {
		t.Fatal("lost verified data")
	}
}
