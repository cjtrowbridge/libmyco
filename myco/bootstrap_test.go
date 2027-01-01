// Bootstrap isolated empty and returning nodes from separate trust inputs.
// No failed, late or overlapping attempt may install a directory.
package myco

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

func directorySeed(t *testing.T, lab *torlab.Lab, doc, cert string) torlink.DirectorySeed {
	t.Helper()
	cache, hop := torlab.Seed(t)
	request := 0
	return torlink.DirectorySeed{Hop: hop, Stream: func(ctx context.Context) (net.Conn, error) {
		request++
		switch request {
		case 1:
			return cache.Stream(t, 0, sendConsensus(doc, nil)), nil
		case 2:
			if cert == "" {
				return nil, ErrDirectory
			}
			return cache.Stream(t, 0, sendDirectoryBody("/tor/keys/all", cert, nil)), nil
		case 3:
			return cache.Stream(t, 0, lab.Micro([]int{0, 1, 2, 3, 4, 5, 6, 7}, "ok")), nil
		case 4:
			return cache.Stream(t, 0, lab.Micro([]int{8, 9, 10, 11}, "ok")), nil
		}
		t.Fatal("unbounded requests")
		return nil, ErrDirectory
	}}
}

func TestNET001PinnedStart(t *testing.T) {
	lab := torlab.New(t)
	ctx := t.Context()
	key := randomKey()
	root := t.TempDir()
	n := testNode(t, root)
	pins := []string{lab.Pin}
	var empty torlink.DirectorySeed
	for _, bad := range [][]string{{lab.Pin, lab.Pin}, {"bad"}} {
		_, err := n.bootstrapDirectory(ctx, key, bad, true, empty)
		if err != ErrDirectory {
			t.Fatal("invalid pins", err)
		}
	}
	_, err := n.bootstrapDirectory(ctx, key, pins, true, empty)
	if err == nil {
		t.Fatal("missing seed")
	}
	for _, cert := range []string{"", lab.Cert + lab.Cert} {
		_, err = n.bootstrapDirectory(ctx, key, pins, true, directorySeed(t, lab, lab.Consensus, cert))
		if err == nil || n.directory != nil {
			t.Fatal("failed startup installed state")
		}
	}
	_, err = n.bootstrapDirectory(ctx, key, pins, true, directorySeed(t, lab, "X"+lab.Consensus[1:], lab.Cert))
	if err != ErrDirectory {
		t.Fatal("unauthenticated startup")
	}
	current, err := n.bootstrapDirectory(ctx, key, pins, true, directorySeed(t, lab, lab.Consensus, lab.Cert))
	requireOK(t, err)
	_, err = n.bootstrapDirectory(ctx, key, pins, false, empty)
	if err != ErrDirectory {
		t.Fatal("active guard bypassed")
	}
	requireOK(t, n.Close())
	n = testNode(t, root)
	_, err = n.bootstrapDirectory(ctx, key, pins, true, empty)
	if err != os.ErrExist {
		t.Fatal("reinitialized")
	}
	_, err = n.bootstrapDirectory(ctx, randomKey(), pins, false, empty)
	if err == nil {
		t.Fatal("wrong key")
	}
	_, err = n.bootstrapDirectory(ctx, key, pins, false, directorySeed(t, lab, lab.Previous, lab.Cert))
	if err != ErrDirectory || n.directory != nil {
		t.Fatal("rollback")
	}
	again, err := n.bootstrapDirectory(ctx, key, pins, false, directorySeed(t, lab, lab.Consensus, lab.Cert))
	if err != nil || again != current {
		t.Fatal("failed reopen", err)
	}
}

func TestNET003BootstrapCancellation(t *testing.T) {
	ctx := t.Context()
	lab := torlab.New(t)
	key := randomKey()
	pins := []string{lab.Pin}
	for _, mode := range []string{"suspend", "close", "install"} {
		n := testNode(t, t.TempDir())
		seed := directorySeed(t, lab, lab.Consensus, lab.Cert)
		a, b := net.Pipe()
		defer b.Close()
		seed.Stream = func(context.Context) (net.Conn, error) {
			return a, nil
		}
		done := make(chan error, 1)
		go func() {
			_, err := n.bootstrapDirectory(ctx, key, pins, true, seed)
			done <- err
		}()
		requireOK(t, b.SetReadDeadline(time.Now().Add(3*time.Second)))
		_, err := b.Read(make([]byte, 1))
		requireOK(t, err)
		_, err = n.bootstrapDirectory(ctx, key, pins, true, seed)
		if err != ErrDirectory {
			t.Fatal("overlapping startup")
		}
		switch mode {
		case "suspend":
			requireOK(t, n.SetSuspended(ctx, true))
		case "close":
			requireOK(t, n.Close())
		case "install":
			_, err = n.InitializeTorDirectory(ctx, key, TorDirectory{Authorities: pins, Certificates: map[string][]byte{lab.Pin: []byte(lab.Cert)}, Consensus: []byte(lab.Consensus)})
			requireOK(t, err)
		}
		select {
		case err := <-done:
			if err == nil || a.SetDeadline(time.Now()) == nil || n.bootstrapCancel != nil {
				t.Fatal("late work", mode)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("stalled", mode)
		}
	}
}

func TestNET003ColdCache(t *testing.T) {
	lab := torlab.New(t)
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	seed := directorySeed(t, lab, lab.Consensus, lab.Cert)
	_, err := n.bootstrapDirectory(ctx, randomKey(), []string{lab.Pin}, true, seed)
	requireOK(t, err)
	_, err = n.transport.ColdDescriptors(n.directory, torlink.DirectorySeed{})
	if err != torlink.ErrLink {
		t.Fatal("invalid seed")
	}
	seed.Stream = func(context.Context) (net.Conn, error) {
		return nil, ErrDirectory
	}
	cache, err := n.transport.ColdDescriptors(n.directory, seed)
	requireOK(t, err)
	docs, err := cache.Step(ctx, func(context.Context, int) (net.Conn, error) {
		t.Fatal("cold request changed to a guard request")
		return nil, ErrDirectory
	})
	if err != torlink.ErrLink || docs != nil {
		t.Fatal("unavailable seed")
	}
	a, b := net.Pipe()
	defer b.Close()
	seed.Stream = func(context.Context) (net.Conn, error) {
		return a, nil
	}
	cache, err = n.transport.ColdDescriptors(n.directory, seed)
	requireOK(t, err)
	done := make(chan error, 1)
	go func() {
		_, err := cache.Step(ctx, nil)
		done <- err
	}()
	requireOK(t, b.SetReadDeadline(time.Now().Add(3*time.Second)))
	_, err = b.Read(make([]byte, 1))
	requireOK(t, err)
	requireOK(t, n.SetSuspended(ctx, true))
	select {
	case err := <-done:
		if err == nil || a.SetDeadline(time.Now()) == nil {
			t.Fatal("stale stream")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stalled cache")
	}
}

func TestNET003PendingColdSource(t *testing.T) {
	lab := torlab.New(t)
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	seed := directorySeed(t, lab, lab.Consensus, lab.Cert)
	_, err := n.bootstrapDirectory(ctx, randomKey(), []string{lab.Pin}, true, seed)
	requireOK(t, err)
	started := make(chan struct{})
	seed.Stream = func(wait context.Context) (net.Conn, error) {
		close(started)
		<-wait.Done()
		return nil, wait.Err()
	}
	cache, err := n.transport.ColdDescriptors(n.directory, seed)
	requireOK(t, err)
	done := make(chan error, 1)
	go func() {
		_, err := cache.Step(ctx, nil)
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("not waiting")
	}
	requireOK(t, n.SetSuspended(ctx, true))
	select {
	case err := <-done:
		if err != torlink.ErrLink {
			t.Fatal("unexpected completion", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("suspension left a pending source")
	}
}

func TestNET003InactivePreflight(t *testing.T) {
	ctx := t.Context()
	lab := torlab.New(t)
	n := testNode(t, t.TempDir())
	key := randomKey()
	pins := []string{lab.Pin}
	_, err := n.bootstrapDirectory(ctx, key, pins, true, directorySeed(t, lab, lab.Consensus, lab.Cert))
	requireOK(t, err)
	_, err = n.refreshEpoch(ctx, key, nil)
	if err != ErrDirectory {
		t.Fatal("empty roster")
	}
	_, err = lab.Snapshot.GuardHop(time.Now(), len(lab.Snapshot.Relays), lab.Docs)
	if err == nil {
		t.Fatal("unlisted guard")
	}
	requireOK(t, n.SetSuspended(ctx, true))
	_, err = n.bootstrapDirectory(ctx, key, pins, false, torlink.DirectorySeed{})
	if err != ErrSuspended {
		t.Fatal("suspended cold start")
	}
	requireOK(t, n.SetSuspended(ctx, false))
	_, err = n.refreshEpoch(ctx, key, pins)
	if err != ErrDirectory {
		t.Fatal("resumed without directory")
	}
}
