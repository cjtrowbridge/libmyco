// Exercise credential failures with real files and deterministic cancellation.
// Keep fault setup outside the public API and never use live credentials.
package myco

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Cancel after the first successful check to model cancellation during load.
type cancelAfterCheck struct {
	context.Context
	cancel context.CancelFunc
}

func (c cancelAfterCheck) Err() error {
	err := c.Context.Err()
	c.cancel()
	return err
}

func TestID001InterruptedLoad(t *testing.T) {
	n := testNode(t, t.TempDir())
	key := randomKey()
	id, err := n.GenerateCredentials(t.Context(), key)
	requireOK(t, err)
	requireOK(t, n.LockAccount(id))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err = n.LoadAccount(cancelAfterCheck{ctx, cancel}, id, key)
	if err != context.Canceled || len(n.active) != 0 {
		t.Fatal("interrupted unlock activated signer", err)
	}
	_, err = n.ImportCredentials(ctx, nil, nil, nil)
	if err != context.Canceled {
		t.Fatal(err)
	}
	var missing context.Context
	if n.LoadAccount(missing, id, key) == nil {
		t.Fatal("missing context accepted")
	}
	requireOK(t, n.LoadAccount(t.Context(), id, key))
	requireOK(t, n.Close())
	_, err = n.Accounts()
	if err != ErrClosed || n.LockAccount(id) != ErrClosed {
		t.Fatal("closed node accepted account operations")
	}
}

func TestSEC001InvalidDescriptors(t *testing.T) {
	dir := t.TempDir()
	n := testNode(t, dir)
	for _, name := range []string{prefix + "short", prefix + strings.Repeat("zz", 32), prefix + strings.Repeat("AB", 32)} {
		path := filepath.Join(dir, name)
		requireOK(t, os.WriteFile(path, nil, 0600))
		ids, err := n.Accounts()
		if ids != nil || err != ErrCredentials {
			t.Fatal("invalid descriptor accepted", err)
		}
		requireOK(t, os.Remove(path))
	}
	// A removed directory cannot accept new records.
	requireOK(t, os.Remove(dir))
	_, err := n.GenerateCredentials(t.Context(), randomKey())
	if err != ErrStorage || len(n.active) != 0 {
		t.Fatal("failed storage activated signer", err)
	}
}

func TestPRV001UnreadableDirectory(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "private-directory-marker")
	requireOK(t, err)
	defer file.Close()
	// A file descriptor without directory semantics forces ReadDir to fail.
	n := &Node{dir: file}
	ids, err := n.Accounts()
	if ids != nil || err != ErrStorage {
		t.Fatal("directory error leaked or ignored", err)
	}
}

func TestID001RecordIOFailures(t *testing.T) {
	dir := t.TempDir()
	n := testNode(t, dir)
	key := randomKey()
	id, err := n.GenerateCredentials(t.Context(), key)
	requireOK(t, err)
	data, err := n.read(filename(id))
	requireOK(t, err)
	path := filepath.Join(dir, ".myco-stage-fault")
	requireOK(t, os.WriteFile(path, data, 0600))
	writeOnly, err := os.OpenFile(path, os.O_WRONLY, 0)
	requireOK(t, err)
	defer writeOnly.Close()
	got, err := readRecord(writeOnly)
	if got != nil || err != ErrStorage {
		t.Fatal("read failure accepted")
	}
	readOnly, err := os.Open(path)
	requireOK(t, err)
	err = n.commit(t.Context(), readOnly, filename(AccountID{}), data)
	if err != ErrStorage {
		t.Fatal("write failure ignored", err)
	}
	unlinked, err := os.CreateTemp(dir, ".myco-stage-lost")
	requireOK(t, err)
	requireOK(t, os.Remove(unlinked.Name()))
	err = n.commit(t.Context(), unlinked, filename(AccountID{}), data)
	if err != ErrStorage {
		t.Fatal("link failure ignored", err)
	}
	_, err = n.read(filename(AccountID{}))
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed commit created a record", err)
	}
	after, err := n.read(filename(id))
	requireOK(t, err)
	if !bytes.Equal(after, data) {
		t.Fatal("prior record changed")
	}
}
