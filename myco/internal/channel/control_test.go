// Inspect service registration and client rendezvous on separate TLS circuits.
// Verify the last-hop nonce, the ephemeral signature and role isolation.
package channel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha1"
	"crypto/sha3"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func observe(conn *tls.Conn, id [4]byte, peers [3]synthetic, mode string, cancel context.CancelFunc) ([]byte, error) {
	var cell [514]byte
	_, err := io.ReadFull(conn, cell[:])
	if err != nil || [4]byte(cell[:]) != id || cell[4] != 3 {
		return nil, ErrLink
	}
	body := cell[5:]
	for _, peer := range peers {
		peer.read.XORKeyStream(body, body)
	}
	keys := peers[2].keys
	received := [4]byte(body[5:9])
	clear(body[5:9])
	sum := sha1.Sum(append(bytes.Clone(keys[:20]), body...))
	if received != [4]byte(sum[:]) {
		return nil, ErrLink
	}
	size := binary.BigEndian.Uint16(body[9:11])
	var value []byte
	reply := [514]byte{4: 3}
	copy(reply[:4], id[:])
	switch body[0] {
	case 32:
		if size != 134 {
			return nil, ErrLink
		}
		intro := body[11:145]
		value = intro[3:35]
		hash := sha3.New256()
		hash.Write([]byte{0, 0, 0, 0, 0, 0, 0, 20})
		hash.Write(keys[72:92])
		hash.Write(intro[:36])
		if !bytes.Equal(hash.Sum(nil), intro[36:68]) || intro[0] != 2 || intro[2] != 32 || intro[35] != 0 || intro[69] != 64 ||
			!ed25519.Verify(value, append([]byte("Tor establish-intro cell v1"), intro[:68]...), intro[70:]) {
			return nil, ErrLink
		}
		reply[5] = 38
		reply[15] = 1
		if mode == "malformed" {
			reply[16] = 1
		}
	case 33:
		if size != 20 {
			return nil, ErrLink
		}
		value = body[11:31]
		reply[5] = 39
		if mode == "wrong" {
			reply[5] = 38
		}
		if mode == "cancel" {
			cancel()
			return nil, ErrLink
		}
	default:
		return nil, ErrLink
	}
	sum = sha1.Sum(append(bytes.Clone(keys[20:40]), reply[5:]...))
	copy(reply[10:14], sum[:])
	for i := 2; i >= 0; i-- {
		peers[i].write.XORKeyStream(reply[5:], reply[5:])
	}
	_, err = conn.Write(reply[:])
	return value, err
}

func TestNET001Control(t *testing.T) {
	for _, mode := range []string{"intro", "rend", "malformed", "wrong", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			master := makeKey(t)
			peers, hops := endpoints(t, master)
			leaf := makeLeaf(t)
			data := greeting(proof(t, master, leaf.Certificate[0]))
			hops[2].Introduction = true
			hops[2].Rendezvous = true
			client, remote := net.Pipe()
			defer remote.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			observed := make(chan []byte, 1)
			go func() {
				var value []byte
				err := server(remote, leaf, data, func(conn *tls.Conn) error {
					return simulate(conn, peers, "success", cancel, func(c *tls.Conn, id [4]byte, s [3]synthetic) error {
						var err error
						value, err = observe(c, id, s, mode, cancel)
						return err
					})
				})
				if err != nil {
					remote.Close()
				}
				observed <- value
			}()
			circuit, err := build(ctx, client, hops)
			if err != nil {
				t.Fatal(err)
			}
			defer circuit.Close()
			var got []byte
			if mode == "intro" || mode == "malformed" {
				var key [32]byte
				key, err = circuit.Register(ctx)
				got = key[:]
			} else {
				var cookie [20]byte
				cookie, err = circuit.Reserve(ctx)
				got = cookie[:]
			}
			value := <-observed
			if mode == "intro" || mode == "rend" {
				if err != nil || !bytes.Equal(got, value) || bytes.Equal(got, make([]byte, len(got))) {
					t.Fatal("establishment failed", err)
				}
			} else if err == nil || !bytes.Equal(got, make([]byte, len(got))) {
				t.Fatal("unexpected role confirmed")
			}
			_, err = circuit.Reserve(ctx)
			if err != ErrLink {
				t.Fatal("reservation reused")
			}
			_, err = circuit.Register(ctx)
			if err != ErrLink {
				t.Fatal("registration reused")
			}
		})
	}
}

func TestNET003ControlBounds(t *testing.T) {
	client, remote := net.Pipe()
	remote.Close()
	client.Close()
	closed := Circuit{layers: make([]layer, 3), intro: true, link: &Link{conn: tls.Client(client, &tls.Config{})}}
	_, closedErr := closed.Register(t.Context())
	if closedErr != ErrLink {
		t.Fatal("closed control")
	}
	if !acknowledged(nil) || !acknowledged([]byte{1, 77, 1, 0}) || acknowledged([]byte{0, 1}) || acknowledged([]byte{1, 2, 255}) {
		t.Fatal("extension framing")
	}
	c := Circuit{layers: make([]layer, 3), intro: true}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := c.Register(ctx)
	if err != context.Canceled || c.role != 0 {
		t.Fatal("interrupted registration")
	}
	_, err = relayExchange(nil, [4]byte{}, nil, 0, 0, make([]byte, 499))
	if err != ErrLink {
		t.Fatal("oversized cell")
	}
}
