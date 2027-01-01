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
	hop, err := lab.Snapshot.GuardHop(time.Now(), 0, lab.Docs)
	requireOK(t, err)
	request := 0
	return torlink.DirectorySeed{Hop: hop, Stream: func(ctx context.Context) (net.Conn, error) {
		request++
		switch request {
		case 1:
			return lab.Stream(t, 0, sendConsensus(doc, nil)), nil
		case 2:
			if cert == "" {
				return nil, ErrDirectory
			}
			return lab.Stream(t, 0, sendDirectoryBody("/tor/keys/all", cert, nil)), nil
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
