// Exercise privacy, interruption and tampering of offline guard state.
// Successful signed-directory cases share the in-memory channel fixture.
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

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

func TestPRV001GuardRecord(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	n := testNode(t, dir)
	key := randomKey()
	pin := strings.Repeat("1", 40)
	input := TorDirectory{Authorities: []string{pin}}
	_, err := n.RefreshTorDirectory(ctx, key, input)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing checkpoint repaired")
	}
	aead, err := protection(key)
	requireOK(t, err)
	aad := []byte(guardFile + pin)
	r := guardRecord{last: directory.Consensus{ValidAfter: time.Now().UTC().Truncate(time.Second), Digest: [32]byte{5}}, sample: directory.GuardSample{{3}, {9}}}
	data := aead.Seal(nil, nil, r.encode(), aad)
	requireOK(t, n.save(ctx, guardFile, data))
	filename := filepath.Join(dir, guardFile)
	loaded, err := n.guardRecord(aead, aad)
	requireOK(t, err)
	if !bytes.Equal(loaded.encode(), r.encode()) || bytes.Contains(data, r.sample[0][:]) {
		t.Fatal("guard state changed or visible")
	}
	_, err = n.RefreshTorDirectory(ctx, randomKey(), input)
	if err != ErrDirectory {
		t.Fatal("wrong local key")
	}
	_, err = n.RefreshTorDirectory(ctx, key, TorDirectory{Authorities: []string{strings.Repeat("2", 40)}})
	if err != ErrDirectory {
		t.Fatal("roster substitution")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if n.replaceLocal(canceled, guardFile, []byte("bad")) != context.Canceled {
		t.Fatal("interrupted refresh")
	}
	got, err := os.ReadFile(filename)
	requireOK(t, err)
	if !bytes.Equal(got, data) {
		t.Fatal("checkpoint lost")
	}
	for _, bad := range [][]byte{nil, make([]byte, 500), data[1:], aead.Seal(nil, nil, make([]byte, 40), aad)} {
		requireOK(t, os.WriteFile(filename, bad, 0600))
		_, err = n.RefreshTorDirectory(ctx, key, input)
		if err != ErrDirectory {
			t.Fatal("bad state accepted")
		}
	}
	requireOK(t, os.Remove(filename))
	requireOK(t, os.Mkdir(filename, 0700))
	if n.replaceLocal(ctx, guardFile, data) != ErrStorage {
		t.Fatal("ignored rename failure")
	}
	requireOK(t, os.Remove(filename))
	requireOK(t, os.Symlink("missing", filename))
	_, err = n.RefreshTorDirectory(ctx, key, input)
	if err != ErrStorage {
		t.Fatal("followed link")
	}
}

func TestNET003GuardFailure(t *testing.T) {
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	for _, pins := range [][]string{nil, {"invalid"}, {strings.Repeat("A", 40)}} {
		_, err := n.InitializeTorDirectory(ctx, randomKey(), TorDirectory{Authorities: pins})
		if err != ErrDirectory {
			t.Fatal("bad trust input", err)
		}
	}
	_, err := n.InitializeTorDirectory(ctx, nil, TorDirectory{})
	if err != ErrCredentials {
		t.Fatal(err)
	}
	requireOK(t, n.Close())
	_, err = n.RefreshTorDirectory(ctx, randomKey(), TorDirectory{})
	if err != ErrClosed || n.replaceLocal(ctx, guardFile, nil) != ErrStorage {
		t.Fatal("used closed node")
	}
}

func TestNET003DirectoryLookup(t *testing.T) {
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	now := time.Now()
	epoch := directory.Consensus{ValidAfter: now.Add(-time.Minute), ValidUntil: now.Add(time.Hour)}
	seeds := []Introduction{intro(1)}
	start := func(want error) *Lookup {
		t.Helper()
		l, err := n.DirectoryLookup(ctx, seeds[0].Identity, seeds)
		if err != want {
			t.Fatal(err, want)
		}
		return l
	}
	start(ErrDirectory)
	n.acceptEpoch(directory.Snapshot{Consensus: epoch}, directory.GuardSample{{1}})
	_, err := n.DirectoryLookup(ctx, "invalid", nil)
	if err != ErrRouting {
		t.Fatal(err)
	}
	l := start(nil)
	n.acceptEpoch(directory.Snapshot{Consensus: epoch}, directory.GuardSample{{1}})
	first, err := l.Next(ctx, Provider{}, nil)
	requireOK(t, err)
	epoch.Digest[0]++
	n.acceptEpoch(directory.Snapshot{Consensus: epoch}, directory.GuardSample{{1}})
	step, err := l.Next(ctx, first.Peer, nil)
	if err != ErrDirectory || step.Request != nil {
		t.Fatal("continued after replacement")
	}
	l = start(nil)
	requireOK(t, n.SetSuspended(ctx, true))
	start(ErrSuspended)
	n.acceptEpoch(directory.Snapshot{Consensus: epoch}, directory.GuardSample{{1}})
	_, err = l.Next(ctx, Provider{}, nil)
	if err != ErrSuspended {
		t.Fatal(err)
	}
	requireOK(t, n.SetSuspended(ctx, false))
	start(ErrDirectory)
	n.acceptEpoch(directory.Snapshot{Consensus: epoch}, directory.GuardSample{{1}})
	l = start(nil)
	epoch.ValidUntil = now
	if n.current(&epoch, now) || n.current(n.directory, n.directory.ValidUntil) || n.current(n.directory, n.directory.ValidAfter.Add(-time.Second)) {
		t.Fatal("wrong lifetime")
	}
	requireOK(t, n.Close())
	_, err = l.Next(ctx, Provider{}, nil)
	if err != ErrClosed {
		t.Fatal(err)
	}
}
