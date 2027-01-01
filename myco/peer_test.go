// Exercise separate installation keys and mutually pinned TLS on net.Pipe.
// No listener, network resolution or external trust source participates.
package myco

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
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

func TestSEC001PeerProof(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	requireOK(t, err)
	now := time.Now()
	pair, err := peerCert(key, now)
	requireOK(t, err)
	raw := pair.Certificate[0]
	check := func(change func(*tls.ConnectionState), want error) {
		t.Helper()
		cert, err := x509.ParseCertificate(bytes.Clone(raw))
		requireOK(t, err)
		state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, Version: tls.VersionTLS13, NegotiatedProtocol: "libp2p"}
		if change != nil {
			change(&state)
		}
		if verifyPeer(state, AccountID(pub), now) != want {
			t.Fatal("unexpected peer proof")
		}
	}
	check(nil, nil)
	for _, change := range []func(*tls.ConnectionState){
		func(s *tls.ConnectionState) {
			s.NegotiatedProtocol = "http"
		},
		func(s *tls.ConnectionState) {
			s.PeerCertificates = nil
		},
		func(s *tls.ConnectionState) {
			s.PeerCertificates[0].NotAfter = now
		},
		func(s *tls.ConnectionState) {
			s.PeerCertificates[0].Signature[0] ^= 1
		},
		func(s *tls.ConnectionState) {
			s.PeerCertificates[0].UnhandledCriticalExtensions = []asn1.ObjectIdentifier{{1, 2, 3}}
		},
		func(s *tls.ConnectionState) {
			s.PeerCertificates[0].Extensions = nil
		},
		func(s *tls.ConnectionState) {
			s.PeerCertificates[0].Extensions[0].Value = nil
		},
		func(s *tls.ConnectionState) {
			c := s.PeerCertificates[0]
			c.RawSubjectPublicKeyInfo = bytes.Clone(c.RawSubjectPublicKeyInfo)
			c.RawSubjectPublicKeyInfo[1] ^= 1
		},
	} {
		check(change, errPeer)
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
		} else if err != errPeer || conn != nil || <-done == nil {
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
		if <-done != errPeer {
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
