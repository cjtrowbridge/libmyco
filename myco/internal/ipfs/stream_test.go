// Compare a fixed multistream and Yamux header with independent bytes.
// Exercise fragment boundaries, refusals, stream budgets and peer mismatch.
package ipfs

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"testing"
)

type split struct {
	io.Reader
	io.Writer
}

func TestINT001Selection(t *testing.T) {
	const handshake = "\x13/multistream/1.0.0\n\x0b/tls/1.0.0\n"
	for _, server := range []bool{true, false} {
		for _, raw := range []string{handshake, "", "\xff", "\x13", "\x13/bogus-protocol-id\n", handshake[:20] + "\x0b/noise/0.0\n"} {
			var response bytes.Buffer
			conn := split{bytes.NewBufferString(raw), &response}
			err := agree(conn, server, "/tls/1.0.0")
			if raw == handshake {
				if err != nil || response.String() != raw {
					t.Fatal("agreement")
				}
			} else if err != ErrPeer {
				t.Fatal("downgrade")
			}
		}
	}
	wire, _ := hex.DecodeString("000000010000000100000014132f6d756c746973747265616d2f312e302e300a")
	var encoded bytes.Buffer
	s := &single{conn: &encoded}
	_, err := s.Write([]byte(handshake[:20]))
	if err != nil || !bytes.Equal(wire, encoded.Bytes()) {
		t.Fatal("header")
	}
	for _, offset := range []int{0, 1, 2, 3, 7, 8} {
		damaged := bytes.Clone(wire)
		damaged[offset] ^= 8
		r := &single{conn: bytes.NewBuffer(damaged), server: true}
		_, err = r.Read(make([]byte, 1))
		if err != ErrPeer {
			t.Fatal(offset)
		}
	}
	window := []byte{0, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0}
	wire[3] = 4
	r := &single{conn: bytes.NewBuffer(append(window, wire...)), server: true}
	_, err = r.Read(nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 20)
	_, err = io.ReadFull(r, payload)
	if err != nil || string(payload) != handshake[:20] {
		t.Fatal("window")
	}
	_, err = r.Read(payload)
	if err != ErrPeer {
		t.Fatal("after finish")
	}
	wire[3] = 1
	r = &single{conn: bytes.NewBuffer(bytes.Repeat(wire, 2)), server: true}
	_, err = io.ReadFull(r, payload)
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.Read(payload)
	if err != ErrPeer {
		t.Fatal("second SYN")
	}
}

func TestRES001YamuxLimit(t *testing.T) {
	s := &single{conn: new(bytes.Buffer)}
	_, err := s.Write(make([]byte, maxFrame+1))
	if err != ErrPeer {
		t.Fatal(err)
	}
	for range 8 {
		_, err = s.Write([]byte{1})
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err = s.Write([]byte{2})
	if err != ErrPeer {
		t.Fatal("too many frames")
	}
	updates := bytes.Repeat([]byte{0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}, 9)
	updates[3] = 2
	s = &single{conn: bytes.NewBuffer(updates)}
	_, err = s.Read([]byte{0})
	if err != ErrPeer || s.received != 8 {
		t.Fatal("flood")
	}
	a, b := net.Pipe()
	a.Close()
	b.Close()
	s = &single{conn: a}
	if agree(s, false, Kademlia) != ErrPeer {
		t.Fatal("closed write")
	}
	_, err = Negotiate(t.Context(), a, nil, [32]byte{}, false, Kademlia)
	if err != ErrPeer {
		t.Fatal(err)
	}
	_, err = Negotiate(t.Context(), a, nil, [32]byte{}, false, "/other")
	if err != ErrPeer {
		t.Fatal("unexpected protocol")
	}
}

func TestINT001Stream(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	x, left, _ := ed25519.GenerateKey(rand.Reader)
	y, right, _ := ed25519.GenerateKey(rand.Reader)
	for _, name := range []string{Kademlia, Bitswap} {
		a, b := net.Pipe()
		done := make(chan error, 1)
		go func() {
			defer b.Close()
			server, err := Negotiate(ctx, b, right, [32]byte(x), true, name)
			if err == nil {
				_, err = server.Write([]byte("reply"))
			}
			done <- err
		}()
		client, err := Negotiate(ctx, a, left, [32]byte(y), false, Kademlia)
		if name == Kademlia {
			if err != nil {
				t.Fatal(err)
			}
			data := make([]byte, 5)
			_, err = io.ReadFull(client, data)
			if err != nil || string(data) != "reply" {
				t.Fatal("payload")
			}
		} else if err != ErrPeer {
			t.Fatal("protocol mismatch")
		}
		a.Close()
		if <-done != err {
			t.Fatal("server selection")
		}
	}
}

func TestNET003StreamCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a, b := net.Pipe()
	defer b.Close()
	done := make(chan error, 1)
	go func() {
		_, err := Negotiate(ctx, a, nil, [32]byte{}, false, Bitswap)
		done <- err
	}()
	var first [1]byte
	_, err := io.ReadFull(b, first[:])
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if <-done != ErrPeer {
		t.Fatal("cancellation")
	}
}
