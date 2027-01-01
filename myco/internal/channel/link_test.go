// Establish TLS 1.3 over an in-memory pair and verify the client transcript.
// Exercise protocol bounds and ensure stalled handshakes can be interrupted.
package channel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

var peer = netip.MustParseAddr("192.0.2.8")

func TestNET001InMemoryTLS(t *testing.T) {
	identity := makeKey(t)
	leaf := makeLeaf(t)
	data := greeting(proof(t, identity, leaf.Certificate[0]))
	for _, valid := range []bool{true, false} {
		client, remote := net.Pipe()
		result := make(chan error, 1)
		if !valid {
			leaf = makeLeaf(t)
		}
		go func() {
			result <- server(remote, leaf, data, nil)
		}()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		link, err := Open(ctx, client, peer, pub(identity))
		cancel()
		remoteErr := <-result
		remote.Close()
		if valid {
			if err != nil || remoteErr != nil || link.conn.ConnectionState().Version != tls.VersionTLS13 {
				t.Fatal("handshake", err, remoteErr)
			}
			link.Close()
		} else if err != ErrLink || link != nil || remoteErr == nil {
			t.Fatal("failed to reject leaf substitution")
		}
	}
}

func TestNET003Cancellation(t *testing.T) {
	id := pub(makeKey(t))
	c, r := net.Pipe()
	defer r.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		var first [1]byte
		r.Read(first[:])
		cancel()
	}()
	link, err := Open(ctx, c, peer, id)
	if err != context.Canceled || link != nil {
		t.Fatal("cancellation", err)
	}
	<-done
	_, err = Open(t.Context(), c, peer, id)
	if err != ErrLink {
		t.Fatal("closed stream")
	}
	_, err = Open(t.Context(), c, netip.Addr{}, id)
	if err != ErrLink {
		t.Fatal("invalid endpoint")
	}
}

type transcript struct {
	io.Reader
	io.Writer
}

func TestRES001HandshakeBounds(t *testing.T) {
	id := makeKey(t)
	leaf := []byte("leaf")
	cert := variable(certs, proof(t, id, leaf))
	auth := variable(challenge, make([]byte, 34))
	badInfo := make([]byte, 514)
	badInfo[4] = netinfo
	badInfo[11] = 255
	huge := bytes.Repeat(variable(padding, make([]byte, 16384)), 4)
	join := func(cells ...[]byte) []byte {
		return bytes.Join(cells, nil)
	}
	for _, data := range [][]byte{
		nil, {0, 0, 7, 0, 1, 4}, {0, 0, 7, 0, 2, 0, 3}, {0, 0, 7, 255, 255}, {0, 1, 7}, hello,
		join(hello, auth), join(hello, variable(certs, nil)), join(hello, cert, variable(challenge, nil)),
		join(hello, cert, auth, badInfo), join(hello, huge), join(hello, bytes.Repeat(variable(padding, nil), 32)),
	} {
		out := new(bytes.Buffer)
		err := negotiate(transcript{bytes.NewReader(data), out}, peer, pub(id), leaf)
		if err != ErrLink || out.Len() != 7 {
			t.Fatal("bad transcript", len(data), err)
		}
	}
	c, r := net.Pipe()
	r.Close()
	defer c.Close()
	if negotiate(c, peer, [ed25519.PublicKeySize]byte{}, leaf) != ErrLink {
		t.Fatal("write failure")
	}
}
