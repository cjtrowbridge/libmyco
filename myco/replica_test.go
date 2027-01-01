// Hold an approved copy after the original publisher stops.
// Exercise the actual follow claim, retention and signed import path.
package myco

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

func (b *blockTrial) replicate(t *testing.T, host *Node) {
	t.Helper()
	ctx := t.Context()
	publisher := testNode(t, t.TempDir())
	id, err := publisher.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	original, err := publisher.Publish(ctx, id, sampleFeed(), time.Now().Add(time.Hour))
	requireOK(t, err)
	b.feed, err = host.ImportPublication(ctx, original.Name, original.Signed, original.RSS)
	requireOK(t, err)
	requireOK(t, host.AllowSharing(ctx, b.owner, b.feed.Name, b.feed.Sequence))
	requireOK(t, publisher.Close())
}

func (b blockTrial) lookup() LookupStep {
	return LookupStep{Record: b.feed.Record, Signed: b.feed.Signed, Providers: []Provider{{b.source.Identity, b.source.Onion}}}
}

func (b blockTrial) sync(t *testing.T, ctx context.Context, mode string, host, reader *Node, docs map[[32]byte][]byte, open torlink.GuardStream) {
	t.Helper()
	id, err := reader.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	name := b.feed.Name
	requireOK(t, reader.Follow(ctx, id, name))
	var contact torlink.Contact
	run := func() (Publication, error) {
		return reader.syncFollow(ctx, id, name, b.lookup(), b.source, b.readerKey, &contact, docs, open)
	}
	var other *torlab.Lab
	if mode == "follow-epoch" {
		other = torlab.New(t)
	}
	start := time.Now()
	result := make(chan error, 1)
	go func() {
		time.Sleep(time.Second)
		_, err := run()
		if err != ErrBudget {
			result <- errors.New("expected competing job to be refused")
			return
		}
		switch mode {
		case "follow-unfollow":
			err = reader.Unfollow(ctx, id, name)
		case "follow-lock":
			err = reader.LockAccount(id)
		case "follow-epoch":
			sample, loadErr := other.Snapshot.InitialGuards(time.Now())
			if loadErr != nil {
				result <- loadErr
				return
			}
			reader.mu.Lock()
			reader.acceptEpoch(other.Snapshot, sample)
			reader.mu.Unlock()
			err = nil
		case "follow-suspend":
			err = reader.SetSuspended(ctx, true)
		case "follow-withdraw":
			err = host.StopSharing(ctx, b.owner, name)
		default:
			err = nil
		}
		result <- err
	}()
	notice := reader.WatchPublications()
	got, err := run()
	requireOK(t, <-result)
	select {
	case <-notice:
		if mode != "follow-complete" {
			t.Fatal("interrupted update notified")
		}
	default:
		if mode == "follow-complete" {
			t.Fatal("missing update notice")
		}
	}
	if reader.update != nil {
		t.Fatal("unreleased slot")
	}
	if mode == "follow-complete" {
		requireOK(t, err)
		if !bytes.Equal(got.RSS, b.feed.RSS) || !bytes.Equal(got.Signed, b.feed.Signed) || time.Since(start) != 15*time.Second {
			t.Fatal("publication changed")
		}
		status, err := reader.Retention(ctx, id, name, 0)
		requireOK(t, err)
		if !status.Following || status.Latest != got.Sequence || status.Sharing || status.Pinned {
			t.Fatal("unexpected retention", status)
		}
		_, err = run()
		requireOK(t, err)
		return
	}
	if mode == "follow-withdraw" {
		if err != torlink.ErrLink {
			t.Fatal("withdrawn leaf", err)
		}
	} else if err != context.Canceled || time.Since(start) != time.Second {
		t.Fatal("late cancellation", err, time.Since(start))
	}
	for _, cid := range []string{b.feed.Root, b.feed.FeedCID} {
		_, err = reader.Block(ctx, cid)
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal("partial storage", err)
		}
	}
}

func TestREP001FollowApproval(t *testing.T) {
	ctx := t.Context()
	reader, lab, _ := renewalNode(t)
	host := testNode(t, t.TempDir())
	address, err := host.CreateOnionIdentity(ctx, randomKey())
	requireOK(t, err)
	b := prepareBlocks(t, host, reader, address)
	id, err := reader.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	never := func(context.Context, int) (net.Conn, error) {
		t.Fatal("unexpected stream")
		return nil, torlink.ErrLink
	}
	run := func(reply LookupStep) error {
		_, err := reader.syncFollow(ctx, id, b.feed.Name, reply, b.source, b.readerKey, new(torlink.Contact), lab.Docs, never)
		return err
	}
	if run(b.lookup()) != ErrPrivate || run(LookupStep{}) != ErrIntroduction {
		t.Fatal("unapproved")
	}
	requireOK(t, reader.Follow(ctx, id, b.feed.Name))
	bad := b.lookup()
	bad.Record.Sequence++
	if run(bad) != ErrRecord {
		t.Fatal("wrong revision")
	}
	bad.Signed = make([]byte, recordLimit+1)
	if run(bad) != ErrRecord {
		t.Fatal("oversize")
	}
	bad.Signed = nil
	if run(bad) != ErrRecord {
		t.Fatal("absent signature")
	}
	newer, err := host.Publish(ctx, b.owner, sampleFeed(), time.Now().Add(time.Hour))
	requireOK(t, err)
	_, err = reader.ImportPublication(ctx, newer.Name, newer.Signed, newer.RSS)
	requireOK(t, err)
	if run(b.lookup()) != ErrRollback {
		t.Fatal("stale update")
	}
	requireOK(t, reader.LockAccount(id))
	if run(b.lookup()) != ErrLocked {
		t.Fatal("locked")
	}
}

func TestNET003FollowLookup(t *testing.T) {
	ctx := t.Context()
	lab := torlab.New(t)
	reader, router := handoffStore(t, lab), handoffStore(t, lab)
	name := router.id.Name()
	requireOK(t, reader.n.Follow(ctx, reader.id, name))
	attempts := 0
	unavailable := func(context.Context, int) (net.Conn, error) {
		attempts++
		return nil, torlink.ErrLink
	}
	path := followPath{router.contact, reader.device, new(torlink.Contact), reader.docs, unavailable}
	run := func(ctx context.Context, pin Introduction) error {
		_, err := reader.n.runFollow(ctx, reader.id, name, path, &pin, LookupStep{})
		return err
	}
	if run(nil, router.contact) != ErrIntroduction || run(ctx, Introduction{}) != ErrIntroduction {
		t.Fatal("invalid query")
	}
	if run(ctx, router.contact) != torlink.ErrLink || attempts != 1 || reader.n.update != nil {
		t.Fatal("unbounded lookup")
	}
	requireOK(t, reader.n.SetSuspended(ctx, true))
	_, err := reader.n.lookupFollow(ctx, name, router.contact, path)
	if err != ErrSuspended || attempts != 1 {
		t.Fatal("lookup after suspension")
	}
}
