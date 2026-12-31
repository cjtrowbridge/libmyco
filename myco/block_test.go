// Test raw CIDv1 addressing with independently computed Python hashlib vectors.
// Exercise local corruption, cancellation and safe sharing across concurrent callers.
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

const helloCID = "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e"
const emptyCID = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"

func TestSTO001Blocks(t *testing.T) {
	dir := t.TempDir()
	ctx := t.Context()
	n := testNode(t, dir)
	_, err := n.Block(ctx, helloCID)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	for text, id := range map[string]string{"": emptyCID, "hello world": helloCID} {
		input := []byte(text)
		got, err := n.PutBlock(ctx, input)
		requireOK(t, err)
		if got != id {
			t.Fatal("wrong CID")
		}
		requireOK(t, n.ImportBlock(ctx, id, input))
		clear(input)
		data, err := n.Block(ctx, id)
		requireOK(t, err)
		if string(data) != text {
			t.Fatal("wrong bytes")
		}
		clear(data)
	}
	ids, err := n.Accounts()
	requireOK(t, err)
	files, err := os.ReadDir(dir)
	requireOK(t, err)
	if len(ids) != 0 || len(files) != 2 {
		t.Fatal("duplicate files or implicit account")
	}
	requireOK(t, n.Close())
	_, err = n.Block(ctx, helloCID)
	if err != ErrClosed || n.ImportBlock(ctx, helloCID, nil) != ErrClosed {
		t.Fatal("closed store accepted work")
	}
	reopened := testNode(t, dir)
	data, err := reopened.Block(ctx, helloCID)
	requireOK(t, err)
	if string(data) != "hello world" {
		t.Fatal("mutated disk bytes")
	}
}

func TestSTO001Bounds(t *testing.T) {
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	for _, id := range []string{"", helloCID + "x", helloCID[:58] + "f", strings.ToUpper(helloCID), "b" + strings.Repeat("/", 58), "b" + strings.Repeat("a", 58)} {
		_, err := n.Block(ctx, id)
		if err != ErrBlock || n.ImportBlock(ctx, id, nil) != ErrBlock {
			t.Fatal("accepted malformed CID")
		}
	}
	input := make([]byte, MaxBlockSize+1)
	_, err := n.PutBlock(ctx, input)
	if err != ErrTooLarge || n.ImportBlock(ctx, helloCID, input) != ErrTooLarge {
		t.Fatal("missing size check")
	}
	id, err := n.PutBlock(ctx, input[1:])
	requireOK(t, err)
	data, err := n.Block(ctx, id)
	requireOK(t, err)
	if len(data) != MaxBlockSize || !bytes.Equal(data, input[1:]) {
		t.Fatal("maximum-size block lost")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = n.PutBlock(canceled, nil)
	if err != context.Canceled {
		t.Fatal(err)
	}
	if n.ImportBlock(ctx, helloCID, []byte("hello")) != ErrBlock {
		t.Fatal("accepted truncation")
	}
	_, err = n.Block(ctx, helloCID)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal("exposed incomplete block")
	}
}

func TestSTO001Damage(t *testing.T) {
	dir := t.TempDir()
	n := testNode(t, dir)
	ctx := t.Context()
	data := []byte("hello world")
	path := filepath.Join(dir, blockPrefix+helloCID)
	for _, bad := range [][]byte{nil, []byte("hello worLd"), make([]byte, MaxBlockSize+1)} {
		requireOK(t, os.WriteFile(path, bad, 0600))
		got, err := n.Block(ctx, helloCID)
		if err != ErrBlock || got != nil {
			t.Fatal("corruption accepted")
		}
		_, err = n.PutBlock(ctx, data)
		if err != ErrBlock {
			t.Fatal("corruption silently replaced")
		}
	}
	requireOK(t, os.Remove(path))
	requireOK(t, os.Symlink("missing", path))
	_, err := n.Block(ctx, helloCID)
	if err != ErrStorage {
		t.Fatal("followed symlink")
	}
}

func TestSTO001Concurrent(t *testing.T) {
	n := testNode(t, t.TempDir())
	results := make(chan error, 10)
	for range cap(results) {
		go func() {
			results <- n.ImportBlock(t.Context(), helloCID, []byte("hello world"))
		}()
	}
	for range cap(results) {
		requireOK(t, <-results)
	}
}
