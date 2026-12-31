// Check local publication, replication, ordering and interruption.
// Treat all transferred data and local pointers as independently untrusted.
package myco

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sampleFeed() Feed {
	return Feed{Title: "Test", Description: "No remote loads", Profiles: []string{vectorName}, Invitation: "Welcome",
		ToxID: "01" + strings.Repeat("00", 35) + "0100",
		Posts: []Post{{ID: "a", Title: "A & B", Text: "<script>alert()</script>", Attachment: &Attachment{helloCID, 11, "text/plain"}}}}
}

func TestPUB001PublishAndRestart(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	n := testNode(t, dir)
	local := randomKey()
	id, err := n.GenerateCredentials(ctx, local)
	requireOK(t, err)
	feed := sampleFeed()
	expiry := time.Now().Add(time.Hour).UTC()
	_, err = n.Publish(ctx, id, feed, time.Now())
	if err != ErrExpired {
		t.Fatal(err)
	}
	_, err = n.Resolve(ctx, id.Name())
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing name resolved")
	}
	first, err := n.Publish(ctx, id, feed, expiry)
	requireOK(t, err)
	if first.Sequence != 1 || bytes.Contains(first.RSS, []byte("<script>")) || !bytes.Contains(first.RSS, []byte(first.StyleName)) {
		t.Fatal("bad feed")
	}
	requireOK(t, n.Close())
	n = testNode(t, dir)
	_, err = n.Publish(ctx, id, feed, expiry)
	if err != ErrLocked {
		t.Fatal("unexpected signing access")
	}
	requireOK(t, n.LoadAccount(ctx, id, local))
	feed.ToxID = ""
	feed.Profiles = nil
	feed.Posts[0].Text = "Correction"
	second, err := n.Publish(ctx, id, feed, expiry)
	requireOK(t, err)
	if second.Sequence != 2 || first.Root == second.Root || first.StyleCID != second.StyleCID {
		t.Fatal("bad versioning")
	}
	got, err := n.Resolve(ctx, id.Name())
	requireOK(t, err)
	if got.Feed.ToxID != "" || len(got.Feed.Profiles) != 0 || got.Feed.Posts[0].ID != "a" || got.Archived {
		t.Fatal("incorrect profile update")
	}
	old, err := n.revision(id.Name(), 1, expiry)
	requireOK(t, err)
	if !old.Archived || old.Feed.ToxID == "" || old.Feed.Posts[0].Attachment.CID != helloCID || old.Feed.Posts[0].Text != "<script>alert()</script>" {
		t.Fatal("archive lost")
	}
	feed.Posts = nil
	_, err = n.Publish(ctx, id, feed, expiry)
	requireOK(t, err)
	retracted, err := n.Resolve(ctx, id.Name())
	requireOK(t, err)
	if len(retracted.Feed.Posts) != 0 {
		t.Fatal("retraction lost")
	}
}

func TestPUB002Replica(t *testing.T) {
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	reader := testNode(t, t.TempDir())
	key := randomKey()
	id, err := n.GenerateCredentials(ctx, key)
	requireOK(t, err)
	name := id.Name()
	f := sampleFeed()
	expiry := time.Now().Add(time.Hour)
	first, err := n.Publish(ctx, id, f, expiry)
	requireOK(t, err)
	f.Title = "New title"
	second, err := n.Publish(ctx, id, f, expiry)
	requireOK(t, err)
	importCheck := func(signed, data []byte, want error) {
		t.Helper()
		got, err := reader.ImportPublication(ctx, name, signed, data)
		if err != want || err != nil && got.Name != "" {
			t.Fatal(err, want)
		}
	}
	importCheck(nil, nil, ErrRecord)
	importCheck(first.Signed, make([]byte, MaxBlockSize+1), ErrTooLarge)
	importCheck(first.Signed, []byte("garbage"), ErrBlock)
	altered := bytes.Replace(first.RSS, []byte("Test"), []byte("Different"), 1)
	importCheck(first.Signed, altered, ErrBlock)
	bad := first.Record
	bad.Root = blockID(directoryCodec, directoryBlock(blockID(rawCodec, nil), 0))
	importCheck(bad.sign(n.active[id].key), nil, ErrFeed)
	importCheck(first.Signed, first.RSS, nil)
	_, err = reader.commitFeed(ctx, first.Record, first.Signed, first.RSS)
	if err == nil {
		t.Fatal("replaced an immutable record")
	}
	importCheck(first.Signed, first.RSS, nil)
	importCheck(first.Signed, altered, ErrBlock)
	conflict := first.Record
	conflict.Root = second.Root
	importCheck(conflict.sign(n.active[id].key), first.RSS, ErrConflict)
	importCheck(second.Signed, second.RSS, nil)
	importCheck(first.Signed, first.RSS, ErrRollback)
	got, err := reader.Revision(ctx, name, first.Sequence)
	requireOK(t, err)
	if got.Root != first.Root || !bytes.Equal(got.RSS, first.RSS) {
		t.Fatal("archive was altered")
	}
	_, err = reader.Revision(ctx, name, 9)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	_, err = reader.Revision(ctx, "../", 1)
	if err != ErrRecord {
		t.Fatal(err)
	}
	requireOK(t, reader.Close())
	importCheck(first.Signed, first.RSS, ErrClosed)
	_, err = reader.Resolve(ctx, name)
	if err != ErrClosed {
		t.Fatal(err)
	}
	_, err = reader.Revision(ctx, name, 1)
	if err != ErrClosed {
		t.Fatal(err)
	}
}

func TestPUB003Corruption(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	n := testNode(t, dir)
	id, err := n.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	f := sampleFeed()
	expiry := time.Now().Add(time.Hour)
	p, err := n.Publish(ctx, id, f, expiry)
	requireOK(t, err)
	ptr := filepath.Join(dir, sequencePrefix(p.Name)+"1")
	original, err := os.ReadFile(ptr)
	requireOK(t, err)
	for _, bad := range [][]byte{original[:3], append(bytes.Clone(original[:60]), 0)} {
		requireOK(t, os.WriteFile(ptr, bad, 0600))
		_, err = n.Resolve(ctx, p.Name)
		if err != ErrRecord {
			t.Fatal(err)
		}
		_, err = n.Publish(ctx, id, f, expiry)
		if err != ErrRecord {
			t.Fatal("published after bad pointer")
		}
		_, err = n.ImportPublication(ctx, p.Name, p.Signed, p.RSS)
		if err != ErrRecord {
			t.Fatal(err)
		}
	}
	requireOK(t, os.WriteFile(ptr, original, 0600))
	for _, cid := range []string{p.Root, p.FeedCID, p.StyleCID} {
		path := filepath.Join(dir, blockPrefix+cid)
		good, err := os.ReadFile(path)
		requireOK(t, err)
		requireOK(t, os.WriteFile(path, nil, 0600))
		_, err = n.Resolve(ctx, p.Name)
		if err != ErrBlock {
			t.Fatal("served damaged target", err)
		}
		requireOK(t, os.WriteFile(path, good, 0600))
	}
	requireOK(t, os.WriteFile(ptr+"bad", nil, 0600))
	_, err = n.Resolve(ctx, p.Name)
	if err != ErrRecord {
		t.Fatal(err)
	}
	_, err = n.Publish(ctx, id, f, expiry)
	if err != ErrRecord {
		t.Fatal(err)
	}
	_, err = n.ImportPublication(ctx, p.Name, p.Signed, p.RSS)
	if err != ErrRecord {
		t.Fatal(err)
	}
}

func TestPUB001Interrupted(t *testing.T) {
	n := testNode(t, t.TempDir())
	id, err := n.GenerateCredentials(t.Context(), randomKey())
	requireOK(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, err = n.Publish(cancelAfterCheck{ctx, cancel}, id, sampleFeed(), time.Now().Add(time.Hour))
	if err != context.Canceled {
		t.Fatal(err)
	}
	_, err = n.Resolve(t.Context(), id.Name())
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial publication visible")
	}
	_, err = n.Publish(ctx, id, sampleFeed(), time.Now())
	if err != context.Canceled {
		t.Fatal(err)
	}
	_, err = n.Publish(t.Context(), id, Feed{}, time.Now().Add(time.Hour))
	if err != ErrFeed {
		t.Fatal(err)
	}
}

func TestPUB002InvalidLocalFeed(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	n := testNode(t, dir)
	_, err := n.Resolve(ctx, "bad")
	if err != ErrRecord {
		t.Fatal(err)
	}
	id, err := n.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	cid, err := n.PutBlock(ctx, nil)
	requireOK(t, err)
	root := directoryBlock(cid, 0)
	r := Record{id.Name(), blockID(directoryCodec, root), 1, time.Now().Add(time.Hour)}
	requireOK(t, n.ImportBlock(ctx, r.Root, root))
	requireOK(t, n.ImportBlock(ctx, styleCID, []byte(stylesheet)))
	requireOK(t, n.save(ctx, sequencePrefix(r.Name)+"1", append([]byte(cid), r.sign(n.active[id].key)...)))
	_, err = n.Resolve(ctx, r.Name)
	if err != ErrFeed {
		t.Fatal(err)
	}
	requireOK(t, n.Close())
	_, _, err = n.latest(r.Name)
	if err != ErrStorage {
		t.Fatal(err)
	}
}
