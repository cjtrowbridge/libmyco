// Test offline custody and malformed inputs using disposable synthetic keys.
// Inspect private state here only for independent signature and cleanup checks.
package myco

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func testNode(t *testing.T, dir string) *Node {
	t.Helper()
	n, err := Open(t.Context(), Config{DataDir: dir})
	requireOK(t, err)
	t.Cleanup(func() {
		requireOK(t, n.Close())
	})
	return n
}

func randomKey() []byte {
	key := make([]byte, 32)
	rand.Read(key)
	return key
}

func TestCredentialContinuity(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	n := testNode(t, dir)
	local := randomKey()
	recovery := randomKey()
	id, err := n.GenerateCredentials(ctx, local)
	requireOK(t, err)
	key := n.active[id].key
	bundle, err := n.ExportCredentials(id, recovery)
	requireOK(t, err)
	other, err := n.ExportCredentials(id, recovery)
	requireOK(t, err)
	path := filepath.Join(dir, filename(id))
	data, err := os.ReadFile(path)
	requireOK(t, err)
	info, err := os.Stat(path)
	requireOK(t, err)
	if info.Mode().Perm() != 0600 || bytes.Equal(bundle, other) {
		t.Fatal("unsafe mode or nonce reuse")
	}
	for _, secret := range [][]byte{local, recovery, key.Seed()} {
		if bytes.Contains(data, secret) || bytes.Contains(bundle, secret) || strings.Contains(fmt.Sprintf("%+v", n), fmt.Sprint(secret)) {
			t.Fatal("secret disclosed")
		}
	}
	requireOK(t, n.Close())
	if !bytes.Equal(key, make([]byte, len(key))) || len(n.active) != 0 {
		t.Fatal("signer survived shutdown")
	}
	n = testNode(t, dir)
	_, err = n.ExportCredentials(id, recovery)
	if err != ErrLocked {
		t.Fatal("restart must begin locked")
	}
	requireOK(t, n.LoadAccount(ctx, id, local))
	dest := testNode(t, t.TempDir())
	next := randomKey()
	restored, err := dest.ImportCredentials(ctx, bundle, recovery, next)
	requireOK(t, err)
	if id != restored {
		t.Fatal("identity changed")
	}
	requireOK(t, dest.LockAccount(id))
	if dest.LoadAccount(ctx, id, local) == nil {
		t.Fatal("original installation key opened restored copy")
	}
	requireOK(t, dest.LoadAccount(ctx, id, next))
	for _, node := range []*Node{n, dest} {
		challenge := randomKey()
		sig := ed25519.Sign(node.active[id].key, challenge)
		if !ed25519.Verify(id[:], challenge, sig) {
			t.Fatal("wrong signer")
		}
	}
	_, err = n.ImportCredentials(ctx, bundle, recovery, next)
	if !errors.Is(err, os.ErrExist) {
		t.Fatal("duplicate restore", err)
	}
	unchanged, err := os.ReadFile(path)
	requireOK(t, err)
	if !bytes.Equal(data, unchanged) {
		t.Fatal("record replaced")
	}
}

func TestCredentialRejection(t *testing.T) {
	ctx := t.Context()
	local := randomKey()
	_, err := testNode(t, "").GenerateCredentials(ctx, local)
	if err != ErrNoDirectory {
		t.Fatal(err)
	}
	dir := t.TempDir()
	n := testNode(t, dir)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = n.GenerateCredentials(canceled, local)
	if err != context.Canceled {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{nil, make([]byte, 32), local[:31], append(local, 1)} {
		_, err = n.GenerateCredentials(ctx, bad)
		if err != ErrCredentials {
			t.Fatal("bad key length or zero key", err)
		}
	}
	entries, err := os.ReadDir(dir)
	requireOK(t, err)
	if len(entries) != 0 {
		t.Fatal("rejected creation wrote files")
	}
	id, err := n.GenerateCredentials(ctx, local)
	requireOK(t, err)
	second, err := n.GenerateCredentials(ctx, local)
	requireOK(t, err)
	path := filepath.Join(dir, filename(id))
	original, err := os.ReadFile(path)
	requireOK(t, err)
	otherPath := filepath.Join(dir, filename(second))
	other, err := os.ReadFile(otherPath)
	requireOK(t, err)
	mismatched, err := seal(localHeader, id, n.active[second].key, local)
	requireOK(t, err)
	requireOK(t, n.LockAccount(id))
	for _, bad := range [][]byte{other, mismatched, original[:5], append(original, 1)} {
		requireOK(t, os.WriteFile(path, bad, 0600))
		if n.LoadAccount(ctx, id, local) != ErrCredentials || n.active[id] != nil {
			t.Fatal("corrupt or swapped record accepted")
		}
		after, err := os.ReadFile(path)
		requireOK(t, err)
		if !bytes.Equal(after, bad) {
			t.Fatal("evidence overwritten")
		}
	}
	requireOK(t, os.Remove(path))
	err = n.LoadAccount(ctx, id, local)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	requireOK(t, os.Symlink(otherPath, path))
	if n.LoadAccount(ctx, id, local) != ErrStorage {
		t.Fatal("followed symlink")
	}
	requireOK(t, os.Remove(path))
	requireOK(t, os.WriteFile(path, original, 0644))
	requireOK(t, os.Chmod(path, 0644))
	if n.LoadAccount(ctx, id, local) != ErrCredentials {
		t.Fatal("permissive file accepted")
	}
	requireOK(t, n.LoadAccount(ctx, second, local))
}

func TestPortableEnvelope(t *testing.T) {
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	local := randomKey()
	id, err := n.GenerateCredentials(ctx, local)
	requireOK(t, err)
	bundle, err := n.ExportCredentials(id, local)
	requireOK(t, err)
	dest := testNode(t, t.TempDir())
	for i := range bundle {
		bundle[i] ^= 1
		_, err = dest.ImportCredentials(ctx, bundle, local, local)
		if err != ErrCredentials {
			t.Fatal("accepted altered byte", i)
		}
		bundle[i] ^= 1
	}
	data, err := n.read(filename(id))
	requireOK(t, err)
	for _, bad := range [][]byte{nil, bundle[:len(bundle)-1], append(bundle, 0), data} {
		_, err = dest.ImportCredentials(ctx, bad, local, local)
		if err != ErrCredentials {
			t.Fatal("invalid format accepted")
		}
	}
	ids, err := dest.Accounts()
	requireOK(t, err)
	if len(ids) != 0 {
		t.Fatal("bad import created account")
	}
}

func TestCredentialCloseRace(t *testing.T) {
	n := testNode(t, t.TempDir())
	ctx := t.Context()
	local := randomKey()
	id, err := n.GenerateCredentials(ctx, local)
	requireOK(t, err)
	results := make(chan error, 12)
	for range cap(results) {
		go func() {
			results <- n.LoadAccount(ctx, id, local)
		}()
	}
	requireOK(t, n.Close())
	for range cap(results) {
		err = <-results
		if err != nil && err != ErrClosed {
			t.Fatal(err)
		}
	}
	_, err = n.ExportCredentials(id, local)
	if err != ErrClosed || len(n.active) != 0 {
		t.Fatal("signing access after close")
	}
}

func TestStagedWriteAndRestart(t *testing.T) {
	dir := t.TempDir()
	n := testNode(t, dir)
	local := randomKey()
	id, err := n.GenerateCredentials(t.Context(), local)
	requireOK(t, err)
	original, err := n.read(filename(id))
	requireOK(t, err)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	// Exercise cancellation after staging but before the hard-link commit.
	err = n.save(canceled, filename(AccountID{}), original)
	if err != context.Canceled {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	requireOK(t, err)
	if len(files) != 1 {
		t.Fatal("staged file leaked")
	}
	requireOK(t, n.Close())
	// A crash could leave an incomplete temporary file.
	requireOK(t, os.WriteFile(filepath.Join(dir, ".myco-stage-incomplete"), original[:8], 0600))
	n = testNode(t, dir)
	ids, err := n.Accounts()
	requireOK(t, err)
	if len(ids) != 1 || ids[0] != id {
		t.Fatal("temporary file treated as committed identity")
	}
	requireOK(t, n.LoadAccount(t.Context(), id, local))
}

func TestManyAccounts(t *testing.T) {
	dir := t.TempDir()
	n := testNode(t, dir)
	local := randomKey()
	for range 100 {
		id, err := n.GenerateCredentials(t.Context(), local)
		requireOK(t, err)
		requireOK(t, n.LockAccount(id))
	}
	requireOK(t, n.Close())
	n = testNode(t, dir)
	ids, err := n.Accounts()
	requireOK(t, err)
	if len(ids) != 100 || len(n.active) != 0 {
		t.Fatal("unexpected enumeration or implicit unlock")
	}
	requireOK(t, n.LoadAccount(t.Context(), ids[12], local))
	if len(n.active) != 1 || n.active[ids[12]] == nil {
		t.Fatal("unrelated identity unlocked")
	}
}

// Independent v1 fixture from Python cryptography 43.0.0, Ed25519 and AESGCM.
// Seed bytes 0..31, nonce 0..11, recovery key 32 repetitions of 0x42.
func TestIndependentExport(t *testing.T) {
	bundle, err := hex.DecodeString("6d79636f2f6578706f72742f3103a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8000102030405060708090a0b05df93deb529f40c950f4e18ddd05534228cdc79b45cf4fe0b803a3c8609a3e059224f012b622753df51d72bbc017484")
	requireOK(t, err)
	expected, err := hex.DecodeString("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8")
	requireOK(t, err)
	n := testNode(t, t.TempDir())
	id, err := n.ImportCredentials(t.Context(), bundle, bytes.Repeat([]byte{0x42}, 32), randomKey())
	requireOK(t, err)
	if !bytes.Equal(id[:], expected) {
		t.Fatal("independent fixture restored a different identity")
	}
}
