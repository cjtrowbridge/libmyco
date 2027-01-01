// Check the automatic RSS endpoint and rejection of unsafe bootstrap data.
// Every address in these tests is local synthetic data.
package myco

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDSC003PublicHints(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	n := testNode(t, root)
	read := func(want ...Introduction) {
		t.Helper()
		doc, err := n.PublicDocument(ctx, "GET", "/peers")
		requireOK(t, err)
		peers, err := ParseIntroductions(doc.Body)
		if err != nil || !slices.Equal(peers, want) || doc.MediaType != "application/xml; charset=utf-8" {
			t.Fatal("wrong public hints", err)
		}
	}
	read()
	now := time.Now().Unix()
	onion := onionAddress([32]byte{7})
	ipfs := Introduction{"ipfs", onion, 4001, AccountID{2}.Name(), now + 600}
	tox := Introduction{"tox", onion, 33445, strings.Repeat("AB", 32), now + 600}
	original := []Introduction{ipfs, tox}
	requireOK(t, n.SetPublicIntroductions(ctx, original))
	original[0] = tox
	read(ipfs, tox)
	for _, bad := range [][]Introduction{{tox, tox}, {ipfs, ipfs}, {ipfs, {"tox", onion, 4001, tox.Identity, now + 100}}, {{"tox", onion, 1, tox.Identity, now - 1}}, make([]Introduction, 33)} {
		if n.SetPublicIntroductions(ctx, bad) != ErrIntroduction {
			t.Fatal("unsafe hints")
		}
	}
	read(ipfs, tox)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if n.SetPublicIntroductions(canceled, nil) != context.Canceled {
		t.Fatal("lost cancellation")
	}
	read(ipfs, tox)
	requireOK(t, n.SetPublicIntroductions(ctx, []Introduction{tox}))
	read(tox)
	requireOK(t, n.SetPublicIntroductions(ctx, nil))
	read()
	for _, target := range []string{"/peers/", "/peers?protocol=tox", "/peers#", "//peers"} {
		_, err := n.PublicDocument(ctx, "GET", target)
		if err != ErrPrivate {
			t.Fatal(target)
		}
	}
	var full []Introduction
	for i := 1; i <= MaxIntroductions; i++ {
		full = append(full, Introduction{"tox", onion, uint16(i), fmt.Sprintf("%064X", i), now + 300})
	}
	requireOK(t, n.SetPublicIntroductions(ctx, full))
	read(full...)
	requireOK(t, n.Close())
	_, err := n.PublicDocument(ctx, "GET", "/peers")
	if err != ErrClosed {
		t.Fatal(err)
	}
	n = testNode(t, root)
	read()
}

func TestNET002PeerDenial(t *testing.T) {
	now := time.Now().Unix()
	p := Introduction{"tox", onionAddress([32]byte{1}), 443, strings.Repeat("CD", 32), now + 300}
	good := peerRSS([]Introduction{p}, now)
	for _, bad := range [][]byte{nil, good[:len(good)-1], append(good, ' '), make([]byte, 16385), bytes.Replace(good, []byte("<item>"), []byte("<!DOCTYPE x><item>"), 1), peerRSS([]Introduction{p, p}, 0)} {
		_, err := ParseIntroductions(bad)
		if err != ErrIntroduction {
			t.Fatal("accepted malformed feed")
		}
	}
	for _, name := range []string{"127.0.0.1", "example.org", strings.Repeat("!", 56) + ".onion", strings.Repeat("a", 56) + ".onion", onionAddress([32]byte{})} {
		_, ok := onionKey(name)
		if ok {
			t.Fatal(name)
		}
	}
	for _, item := range []Introduction{
		{"http", p.Onion, 80, p.Identity, p.Expires},
		{"ipfs", p.Onion, 80, p.Identity, p.Expires},
		{"tox", p.Onion, 80, p.Identity + "00", p.Expires},
		{"tox", p.Onion, 80, strings.Repeat("0", 64), p.Expires},
		{"tox", p.Onion, 80, strings.Repeat("G", 64), p.Expires},
		{"tox", p.Onion, 0, p.Identity, p.Expires},
		{"tox", p.Onion, 80, p.Identity, now + 90000},
	} {
		_, err := ParseIntroductions(peerRSS([]Introduction{item}, 0))
		if err != ErrIntroduction {
			t.Fatal("invalid hint")
		}
	}
	stale := p
	stale.Expires = now - 10
	stale.Port++
	stale.Identity = strings.Repeat("AB", 32)
	peers := []Introduction{stale, p}
	if !bytes.Equal(peerRSS(peers, now), good) {
		t.Fatal("expired hint exposed")
	}
	parsed, err := ParseIntroductions(peerRSS(peers, 0))
	if err != nil || !slices.Equal(parsed, []Introduction{p}) {
		t.Fatal("expiry", err)
	}
}
