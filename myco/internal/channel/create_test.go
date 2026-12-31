// Python cryptography and hashlib computed this deterministic test transcript.
// The fixture uses repeated test octets 1, 2, 3 and 4 for identity seed,
// relay onion secret, client ephemeral and responder ephemeral respectively.
package channel

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"time"
)

const requestHex = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5cce8d3ad1ccb633ec7b70c17814a5c76ecd029685050d344745ba05870e587d595dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9df1c6e0124b3ef222777b405519e7226026d3753f196a7f29c3f25eec7e769a5485e5d21bb1725cbdf"
const responseHex = "ac01b2209e86354fb853237b5de0f4fab13c7fcbf433a61c019369617fecf10bcb615d05ab347719edb44fc10d55e383ab6c4335f358a98b49b0e440726b1fff79"
const keyHex = "007b1eaef0b355ae72bf6e6e4819f6fa343b547f59fbd8c8f7254a62a40b3866f2b076b54e97ba524739e4c574f719eabcff6cc81d3a67edf40eb1589638167265b77ebf3f448a773dc390eefa026f4cb5ba18a19048ae345e79242f"
const badExtHex = "ac01b2209e86354fb853237b5de0f4fab13c7fcbf433a61c019369617fecf10bb1773c4d8a90d52a013c6170bfd998513c8a9ce91489b7d81676f998c6075a6178"

func decode(value string) []byte {
	data, err := hex.DecodeString(value)
	if err != nil {
		panic(err)
	}
	return data
}

func vector(t *testing.T) *pending {
	t.Helper()
	req := decode(requestHex)
	secret, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	state, err := begin([32]byte(req), [32]byte(req[32:]), secret)
	if err != nil || !bytes.Equal(state.request[:], req) {
		t.Fatal("request mismatch", err)
	}
	return state
}

func TestSEC001FirstHop(t *testing.T) {
	state := vector(t)
	good := decode(responseHex)
	result, err := state.finish(good)
	if err != nil || result != material(decode(keyHex)) {
		t.Fatal("independent handshake failed")
	}
	_, err = state.finish(good)
	if err != ErrLink {
		t.Fatal("accepted reused state")
	}
	for _, bad := range [][]byte{nil, make([]byte, 65), decode(badExtHex)} {
		result, err = vector(t).finish(bad)
		if err != ErrLink || result != (material{}) {
			t.Fatal("accepted malformed response")
		}
	}
	for i := range good {
		bad := bytes.Clone(good)
		bad[i] ^= 1
		result, err = vector(t).finish(bad)
		if err != ErrLink || result != (material{}) {
			t.Fatal("accepted changed response", i)
		}
	}
	_, err = exchange(vector(t).secret, nil)
	if err != ErrLink {
		t.Fatal("invalid peer key")
	}
}

func TestNET001CreateTLS(t *testing.T) {
	identity := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	leaf := makeLeaf(t)
	data := greeting(proof(t, identity, leaf.Certificate[0]))
	req := decode(requestHex)
	onion := [32]byte(req[32:])
	respond := func(conn *tls.Conn) error {
		var cell [514]byte
		_, err := io.ReadFull(conn, cell[:])
		if err != nil || cell[0]&128 == 0 || !bytes.Equal(cell[4:9], []byte{10, 0, 3, 0, 129}) || !bytes.Equal(cell[9:138], req) {
			return ErrLink
		}
		reply := [514]byte{4: 11, 6: 65}
		copy(reply[:4], cell[:4])
		copy(reply[7:], decode(responseHex))
		_, err = conn.Write(reply[:])
		return err
	}
	for _, mode := range []string{"valid", "random", "cancel", "invalid", "stall"} {
		client, remote := net.Pipe()
		result := make(chan error, 1)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		go func() {
			result <- server(remote, leaf, data, func(c *tls.Conn) error {
				if mode == "stall" {
					var cell [514]byte
					io.ReadFull(c, cell[:])
					cancel()
					return ErrLink
				}
				err := respond(c)
				if err != nil {
					remote.Close()
				}
				return err
			})
		}()
		link, err := Open(ctx, client, peer, pub(identity))
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		var circuit *Circuit
		switch mode {
		case "valid":
			circuit, err = link.create(ctx, onion, vector(t).secret)
		case "invalid":
			circuit, err = link.Create(ctx, [32]byte{})
		case "cancel":
			cancel()
			circuit, err = link.Create(ctx, onion)
		default:
			circuit, err = link.Create(ctx, onion)
		}
		remoteErr := <-result
		remote.Close()
		cancel()
		if mode == "valid" {
			if err != nil || remoteErr != nil || circuit.keys != material(decode(keyHex)) {
				t.Fatal("first hop failed", err, remoteErr)
			}
			circuit.Close()
			if circuit.keys != (material{}) {
				t.Fatal("circuit retained material")
			}
		} else {
			if err == nil || circuit != nil || remoteErr == nil {
				t.Fatal("invalid circuit", mode)
			}
			_, err = link.Create(ctx, onion)
			if err != ErrLink {
				t.Fatal("reused link")
			}
		}
	}
}

func TestNET003CreateFraming(t *testing.T) {
	id := [4]byte{128}
	good := [514]byte{0: 128, 4: 11, 6: 65}
	copy(good[7:], decode(responseHex))
	for _, offset := range []int{0, 4, 5, 6} {
		bad := good
		bad[offset] ^= 1
		_, err := createCell(transcript{bytes.NewReader(bad[:]), io.Discard}, id, vector(t))
		if err != ErrLink {
			t.Fatal("wrong framing")
		}
	}
	c, r := net.Pipe()
	r.Close()
	defer c.Close()
	_, err := createCell(c, id, vector(t))
	if err != ErrLink {
		t.Fatal("write error")
	}
}
