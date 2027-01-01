// Exercise separate installation keys and mutually pinned TLS on net.Pipe.
// No listener, network resolution or external trust source participates.
package myco

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/ipfs"
)

func TestID002PeerRestart(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	n := testNode(t, root)
	local := randomKey()
	_, err := n.IPFSPeerID(ctx, local)
	if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	name, err := n.CreateIPFSIdentity(ctx, local)
	requireOK(t, err)
	_, err = n.CreateIPFSIdentity(ctx, local)
	if err != os.ErrExist {
		t.Fatal(err)
	}
	key, err := nameKey(name)
	requireOK(t, err)
	address, err := n.CreateOnionIdentity(ctx, local)
	requireOK(t, err)
	if onionAddress(key) == address {
		t.Fatal("reused key")
	}
	requireOK(t, n.Close())
	n = testNode(t, root)
	got, err := n.IPFSPeerID(ctx, local)
	if got != name || err != nil {
		t.Fatal("lost peer", err)
	}
	_, err = n.IPFSPeerID(ctx, randomKey())
	if err != ErrCredentials {
		t.Fatal(err)
	}
	onion, err := os.ReadFile(filepath.Join(root, onionRecord))
	requireOK(t, err)
	requireOK(t, os.WriteFile(filepath.Join(root, deviceRecord), onion, 0600))
	_, err = n.IPFSPeerID(ctx, local)
	if err != ErrCredentials {
		t.Fatal("onion key as peer")
	}
}

func TestDSC001PeerTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	a, b := testNode(t, t.TempDir()), testNode(t, t.TempDir())
	ka, kb := randomKey(), randomKey()
	first, err := a.CreateIPFSIdentity(ctx, ka)
	requireOK(t, err)
	second, err := b.CreateIPFSIdentity(ctx, kb)
	requireOK(t, err)
	for _, expected := range []string{second, AccountID{7}.Name()} {
		client, server := net.Pipe()
		done := make(chan error, 1)
		go func() {
			defer server.Close()
			conn, err := b.peerTLS(ctx, server, kb, first, true)
			if err == nil {
				_, err = conn.Write([]byte("verified"))
			}
			done <- err
		}()
		conn, err := a.peerTLS(ctx, client, ka, expected, false)
		if expected == second {
			requireOK(t, err)
			var proof [8]byte
			_, err = io.ReadFull(conn, proof[:])
			requireOK(t, err)
			if string(proof[:]) != "verified" {
				t.Fatal("different peer")
			}
			requireOK(t, <-done)
		} else if err != ipfs.ErrPeer || conn != nil || <-done == nil {
			t.Fatal("accepted wrong peer", err)
		}
		client.Close()
	}
	for _, missing := range []bool{true, false} {
		client, server := net.Pipe()
		done := make(chan error, 1)
		go func() {
			_, err := b.peerTLS(ctx, server, kb, AccountID{4}.Name(), true)
			done <- err
		}()
		if missing {
			conn := tls.Client(client, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"libp2p"}})
			conn.HandshakeContext(ctx)
		} else {
			a.peerTLS(ctx, client, ka, second, false)
		}
		client.Close()
		if <-done != ipfs.ErrPeer {
			t.Fatal("unauthenticated client")
		}
	}
	for _, id := range []string{first, "", second} {
		client, server := net.Pipe()
		local := ka
		if id == second {
			local = kb
		}
		_, err = a.peerTLS(ctx, client, local, id, false)
		server.Close()
		if err == nil {
			t.Fatal("invalid peer")
		}
	}
	client, server := net.Pipe()
	defer server.Close()
	child, stop := context.WithCancel(ctx)
	go func() {
		var b [1]byte
		server.Read(b[:])
		stop()
	}()
	_, err = a.peerTLS(child, client, ka, second, false)
	if !errors.Is(err, context.Canceled) {
		t.Fatal("stalled peer", err)
	}
}
