// Check persistent account claims, sharing and bounded public storage.
// Simulate restarts, reductions in capacity and independent withdrawals.
package myco

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestREP001Claims(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	n := testNode(t, dir)
	key := randomKey()
	id, err := n.GenerateCredentials(ctx, key)
	requireOK(t, err)
	other, err := n.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	name := id.Name()
	requireOK(t, n.Follow(ctx, id, name))
	requireOK(t, n.Follow(ctx, id, name))
	status, err := n.Retention(ctx, id, name, 0)
	requireOK(t, err)
	if !status.Following || status.Latest != 0 || status.Sharing {
		t.Fatal(status)
	}
	if !errors.Is(n.Pin(ctx, id, name, 1), os.ErrNotExist) {
		t.Fatal("pinned missing data")
	}
	f := sampleFeed()
	expiry := time.Now().Add(time.Hour)
	p, err := n.Publish(ctx, id, f, expiry)
	requireOK(t, err)
	requireOK(t, n.Pin(ctx, id, name, 1))
	requireOK(t, n.Pin(ctx, other, name, 1))
	requireOK(t, n.Pin(ctx, id, name, 1))
	u, err := n.Usage(ctx)
	requireOK(t, err)
	if u.Files != 7 || u.Bytes != int64(len(p.RSS)+len(stylesheet)+len(directoryBlock(p.FeedCID, len(p.RSS)))+59+len(p.Signed)+3) {
		t.Fatal(u)
	}
	_, err = n.SharedPublication(ctx, name)
	if err != ErrPrivate {
		t.Fatal("implicit grant")
	}
	_, err = n.Publish(ctx, id, f, expiry)
	requireOK(t, err)
	requireOK(t, n.Close())
	n = testNode(t, dir)
	if n.Unpin(ctx, id, name, 1) != ErrLocked {
		t.Fatal("locked account modified")
	}
	requireOK(t, n.LoadAccount(ctx, id, key))
	status, err = n.Retention(ctx, id, name, 1)
	requireOK(t, err)
	if !status.Pinned || !status.Following || status.Sequence != 1 || status.Latest != 2 || status.Enclosures != 1 {
		t.Fatal(status)
	}
	requireOK(t, n.Unpin(ctx, id, name, 1))
	status, err = n.Retention(ctx, id, name, 0)
	requireOK(t, err)
	if !status.Following || status.Pinned || status.Sequence != 2 {
		t.Fatal(status)
	}
	if n.PruneRevision(ctx, name, 1) != ErrProtected {
		t.Fatal("lost second account's pin")
	}
	requireOK(t, n.Pin(ctx, id, name, 2))
	requireOK(t, n.Unfollow(ctx, id, name))
	requireOK(t, n.Unfollow(ctx, id, name))
	status, err = n.Retention(ctx, id, name, 2)
	requireOK(t, err)
	if status.Following || !status.Pinned {
		t.Fatal(status)
	}
}

func TestPRV002Sharing(t *testing.T) {
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	id, err := n.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	other, err := n.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	name := id.Name()
	expiry := time.Now().Add(time.Hour)
	p, err := n.Publish(ctx, id, sampleFeed(), expiry)
	requireOK(t, err)
	requireOK(t, n.AllowSharing(ctx, id, name, 1))
	second, err := n.Publish(ctx, id, sampleFeed(), expiry)
	requireOK(t, err)
	copy, err := n.SharedPublication(ctx, name)
	requireOK(t, err)
	if copy.Root != p.Root || n.PruneRevision(ctx, name, 1) != ErrProtected {
		t.Fatal("grant silently moved")
	}
	requireOK(t, n.AllowSharing(ctx, other, name, 2))
	copy, err = n.SharedPublication(ctx, name)
	requireOK(t, err)
	if copy.Root != second.Root {
		t.Fatal("wrong approved revision")
	}
	requireOK(t, n.StopSharing(ctx, other, name))
	copy, err = n.SharedPublication(ctx, name)
	requireOK(t, err)
	if copy.Root != p.Root {
		t.Fatal("independent grant lost")
	}
	requireOK(t, n.LockAccount(id))
	_, err = n.SharedPublication(ctx, name)
	if err != ErrPrivate || n.AllowSharing(ctx, id, name, 1) != ErrLocked || n.StopSharing(ctx, id, name) != ErrLocked {
		t.Fatal("grant survived lock")
	}
	requireOK(t, n.PruneRevision(ctx, name, 1))
	if n.PruneRevision(ctx, name, 2) != ErrProtected || !errors.Is(n.AllowSharing(ctx, other, name, 1), os.ErrNotExist) {
		t.Fatal("unexpected revision available")
	}
	latest, err := n.Resolve(ctx, name)
	requireOK(t, err)
	if latest.Root != second.Root {
		t.Fatal("shared style lost")
	}
}

func TestREP002Quota(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	author := testNode(t, t.TempDir())
	id, err := author.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	p, err := author.Publish(ctx, id, sampleFeed(), time.Now().Add(time.Hour))
	requireOK(t, err)
	exact, err := author.Usage(ctx)
	requireOK(t, err)
	openBudget := func(limit int64) *Node {
		n, err := Open(ctx, Config{DataDir: dir, StorageBytes: limit})
		requireOK(t, err)
		t.Cleanup(func() {
			n.Close()
		})
		return n
	}
	n := openBudget(exact.Bytes - 1)
	_, err = n.ImportPublication(ctx, p.Name, p.Signed, p.RSS)
	if err != ErrBudget {
		t.Fatal(err)
	}
	u, err := n.Usage(ctx)
	requireOK(t, err)
	if u.Bytes != 0 || u.Files != 0 {
		t.Fatal("partial batch")
	}
	requireOK(t, n.Close())
	n = openBudget(exact.Bytes)
	_, err = n.ImportPublication(ctx, p.Name, p.Signed, p.RSS)
	requireOK(t, err)
	requireOK(t, n.Close())
	n = openBudget(1)
	_, err = n.PutBlock(ctx, []byte("overflow"))
	if err != ErrBudget {
		t.Fatal(err)
	}
	local, err := n.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	if n.Follow(ctx, local, p.Name) != ErrBudget {
		t.Fatal("claim over quota")
	}
	_, err = n.PutBlock(ctx, p.RSS)
	requireOK(t, err)
	_, err = n.Resolve(ctx, p.Name)
	requireOK(t, err)
	_, err = Open(ctx, Config{StorageBytes: -1})
	if err != ErrBudget {
		t.Fatal(err)
	}
	requireOK(t, os.Symlink("x", filepath.Join(dir, blockPrefix+"invalid")))
	_, err = n.PutBlock(ctx, nil)
	if err != ErrStorage {
		t.Fatal("unreadable accounting")
	}
}

func TestREP001Invalid(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	n := testNode(t, dir)
	id, err := n.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	name := id.Name()
	if n.Follow(ctx, id, "../") != ErrRecord || n.PruneRevision(ctx, "", 1) != ErrRecord {
		t.Fatal("bad name")
	}
	_, err = n.Publish(ctx, id, sampleFeed(), time.Now().Add(time.Hour))
	requireOK(t, err)
	_, err = n.Retention(ctx, id, name, 3)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	path := filepath.Join(dir, claimFile(id, name, "follow"))
	for _, bad := range [][]byte{nil, {2}} {
		requireOK(t, os.WriteFile(path, bad, 0600))
		_, err = n.Retention(ctx, id, name, 1)
		if err != ErrStorage {
			t.Fatal("corrupt claim")
		}
	}
	requireOK(t, os.Remove(path))
	requireOK(t, os.Symlink("missing", path))
	if n.Follow(ctx, id, name) != ErrStorage {
		t.Fatal("symlink claim")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if n.removeLocal(canceled, "unknown") != context.Canceled || n.removeLocal(ctx, "unknown") != ErrStorage {
		t.Fatal("invalid cleanup")
	}
	requireOK(t, n.Close())
	_, err = n.SharedPublication(ctx, name)
	if err != ErrClosed || n.PruneRevision(ctx, name, 1) != ErrClosed {
		t.Fatal(err)
	}
	_, err = n.Usage(ctx)
	if err != ErrClosed {
		t.Fatal(err)
	}
	_, err = n.Retention(ctx, id, name, 1)
	if err != ErrClosed {
		t.Fatal(err)
	}
	_, err = n.usage()
	if err != ErrStorage {
		t.Fatal(err)
	}
}

func TestREP001ClaimInventory(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	n := testNode(t, dir)
	id, err := n.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	name := id.Name()
	requireOK(t, n.Follow(ctx, id, name))
	for _, file := range []string{claimFile(id, "x", "1"), claimFile(id, name, "00"), claimFile(id, name, "1")} {
		path := filepath.Join(dir, file)
		requireOK(t, os.WriteFile(path, nil, 0600))
		_, err = n.Claims(ctx, id)
		if err != ErrStorage {
			t.Fatal("accepted malformed claims")
		}
		requireOK(t, os.Remove(path))
	}
	for range 2 {
		_, err = n.Publish(ctx, id, sampleFeed(), time.Now().Add(time.Hour))
		requireOK(t, err)
	}
	requireOK(t, n.Pin(ctx, id, name, 1))
	list, err := n.Claims(ctx, id)
	requireOK(t, err)
	if len(list) != 2 || list[0] != (Claim{name, 1}) || list[1] != (Claim{name, 0}) {
		t.Fatal(list)
	}
	requireOK(t, n.Unpin(ctx, id, name, 1))
	early, cancel := context.WithCancel(ctx)
	defer cancel()
	if n.PruneRevision(cancelAfterCheck{early, cancel}, name, 1) != context.Canceled {
		t.Fatal("pruned after cancel")
	}
	requireOK(t, n.PruneRevision(ctx, name, 1))
	if !errors.Is(n.PruneRevision(ctx, name, 1), os.ErrNotExist) {
		t.Fatal("missing revision")
	}
	requireOK(t, n.LockAccount(id))
	_, err = n.Claims(ctx, id)
	if err != ErrLocked {
		t.Fatal(err)
	}
}
