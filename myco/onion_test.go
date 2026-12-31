// Check the installation identity against Tor's published ONIONADDRESS examples.
// Tests use local data only. No example address is contacted.
package myco

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestNET001OnionVectors(t *testing.T) {
	// https://spec.torproject.org/rend-spec/encoding-onion-addresses.html
	cases := map[string]string{
		"79bcc625184b05194975c28b66b66b0469f7f6556fb1ac3189a79b40dda32f1f": "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion",
		"93f6ad7b54b6391d2b78147a0b2e808e143780de07f1bda6ee7f052d2e9da67b": "sp3k262uwy4r2k3ycr5awluarykdpag6a7y33jxop4cs2lu5uz5sseqd.onion",
		"b8391d2003bb3bd285b035ac8eb30c80c4e2a29bb7a2f0ce0df8743c37ec3593": "xa4r2iadxm55fbnqgwwi5mymqdcofiu3w6rpbtqn7b2dyn7mgwj64jyd.onion",
	}
	for key, want := range cases {
		data, err := hex.DecodeString(key)
		requireOK(t, err)
		if onionAddress([32]byte(data)) != want {
			t.Fatal("v3 address mismatch")
		}
	}
}

func TestID002OnionIsolation(t *testing.T) {
	dir := t.TempDir()
	n := testNode(t, dir)
	ctx := t.Context()
	local := randomKey()
	publisher, err := n.GenerateCredentials(ctx, local)
	requireOK(t, err)
	_, err = n.OnionAddress(ctx, local)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal("implicit onion identity")
	}
	addr, err := n.CreateOnionIdentity(ctx, local)
	requireOK(t, err)
	if addr == onionAddress(publisher) {
		t.Fatal("reused publisher key")
	}
	_, err = n.CreateOnionIdentity(ctx, randomKey())
	if !errors.Is(err, os.ErrExist) {
		t.Fatal("replaced existing key")
	}
	key, err := n.read(onionRecord)
	requireOK(t, err)
	account, err := n.read(filename(publisher))
	requireOK(t, err)
	requireOK(t, n.Close())
	n = testNode(t, dir)
	_, err = n.OnionAddress(ctx, randomKey())
	if err != ErrCredentials {
		t.Fatal("accepted wrong key")
	}
	again, err := n.OnionAddress(ctx, local)
	requireOK(t, err)
	if again != addr || len(n.active) != 0 {
		t.Fatal("identity changed or publisher unlocked")
	}
	path := filepath.Join(dir, onionRecord)
	corrupted := bytes.Clone(key)
	corrupted[len(key)-1] ^= 1
	for _, bad := range [][]byte{account, corrupted, key[:8]} {
		requireOK(t, os.WriteFile(path, bad, 0600))
		_, err = n.OnionAddress(ctx, local)
		if err != ErrCredentials {
			t.Fatal("damaged or substituted key accepted")
		}
		after, err := os.ReadFile(path)
		requireOK(t, err)
		if !bytes.Equal(bad, after) {
			t.Fatal("replaced damaged key")
		}
	}
	requireOK(t, os.WriteFile(filepath.Join(dir, filename(publisher)), key, 0600))
	if n.LoadAccount(ctx, publisher, local) != ErrCredentials {
		t.Fatal("onion record accepted for publishing")
	}
}

func TestNET003OfflineOnionCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	n := testNode(t, t.TempDir())
	local := randomKey()
	_, err := n.CreateOnionIdentity(ctx, nil)
	if err != ErrCredentials {
		t.Fatal("accepted missing protection")
	}
	_, err = n.CreateOnionIdentity(ctx, local)
	requireOK(t, err)
	_, err = n.OnionAddress(cancelAfterCheck{ctx, cancel}, local)
	if err != context.Canceled {
		t.Fatal(err)
	}
	_, err = n.CreateOnionIdentity(ctx, local)
	if err != context.Canceled {
		t.Fatal(err)
	}
	requireOK(t, n.Close())
	_, err = n.OnionAddress(t.Context(), local)
	if err != ErrClosed {
		t.Fatal(err)
	}
}
