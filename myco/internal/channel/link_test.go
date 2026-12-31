// Establish TLS 1.3 over an in-memory pair and verify the client transcript.
// Exercise protocol bounds and ensure stalled handshakes can be interrupted.
package channel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"
)

var peer = netip.MustParseAddr("192.0.2.8")
var hello = []byte{0, 0, 7, 0, 4, 0, 4, 0, 5}

func variable(cmd byte, data []byte) []byte {
	return append(binary.BigEndian.AppendUint16([]byte{0, 0, 0, 0, cmd}, uint16(len(data))), data...)
}

func greeting(proof []byte) []byte {
	info := make([]byte, 514)
	info[4] = netinfo
	info[9] = 4
	info[10] = 4
	return bytes.Join([][]byte{hello, variable(padding, nil), variable(versions, []byte{0, 3}), variable(certs, proof), variable(challenge, make([]byte, 34)), info}, nil)
}

func makeLeaf(t *testing.T) tls.Certificate {
	secret := makeKey(t)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, secret.Public(), secret)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: secret}
}

func server(conn net.Conn, leaf tls.Certificate, data []byte, next func(*tls.Conn) error) error {
	server := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true})
	var intro [7]byte
	_, err := io.ReadFull(server, intro[:])
	if err != nil || intro != [7]byte{0, 0, 7, 0, 2, 0, 4} {
		return ErrLink
	}
	_, err = server.Write(data)
	if err != nil {
		return err
	}
	var reply [514]byte
	_, err = io.ReadFull(server, reply[:])
	expected := [514]byte{4: 8, 9: 4, 10: 4, 11: 192, 12: 0, 13: 2, 14: 8}
	if err != nil || reply != expected {
		return ErrLink
	}
	if next != nil {
		return next(server)
	}
	return nil
}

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
