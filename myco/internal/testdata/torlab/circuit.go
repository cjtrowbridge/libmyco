// Check three-hop extension transcripts and simulate encrypted relay replies.
// Disposable identities and in-memory links only. Never imported by shipping code.
package torlab

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha3"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net/netip"
	"testing"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

const protocol = "ntor3-curve25519-sha3_256-1"

func encapsulate(b []byte) []byte {
	header := binary.BigEndian.AppendUint64(nil, uint64(len(b)))
	return append(header, b...)
}

func ntorInput(label string, parts ...[]byte) []byte {
	prefix := encapsulate([]byte(protocol + ":" + label))
	return append(prefix, bytes.Join(parts, nil)...)
}

func cryptMessage(key, data []byte) {
	block, _ := aes.NewCipher(key[:32])
	cipher.NewCTR(block, make([]byte, 16)).XORKeyStream(data, data)
}

type Synthetic struct {
	Hop         directory.Hop
	secret      *ecdh.PrivateKey
	Keys        [92]byte
	Read, Write cipher.Stream
}

func Endpoints(t *testing.T, identity ed25519.PrivateKey) ([3]Synthetic, [3]directory.Hop) {
	var peers [3]Synthetic
	var hops [3]directory.Hop
	for i, ip := range []string{"192.0.2.8:9001", "198.51.100.1:9002", "203.0.113.1:9003"} {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if i != 0 {
			identity = MakeKey(t)
		}
		hops[i] = directory.Hop{Endpoint: netip.MustParseAddrPort(ip), Identity: [20]byte{byte(i + 1)}, Ed25519: Pub(identity), Ntor: [32]byte(key.PublicKey().Bytes())}
		peers[i] = Synthetic{Hop: hops[i], secret: key}
	}
	return peers, hops
}

func (s *Synthetic) answer(req []byte) ([]byte, error) {
	if !bytes.Equal(req[:32], s.Hop.Ed25519[:]) || !bytes.Equal(req[32:64], s.Hop.Ntor[:]) {
		return nil, ErrLink
	}
	x, err := ecdh.X25519().NewPublicKey(req[64:96])
	if err != nil {
		return nil, err
	}
	xb, err := s.secret.ECDH(x)
	if err != nil {
		return nil, err
	}
	ver := encapsulate([]byte("circuit extend"))
	phase := sha3.SumSHAKE256(ntorInput("kdf_phase1", xb, req[:32], req[64:96], req[32:64], []byte(protocol), ver), 64)
	mac := sha3.Sum256(ntorInput("msg_mac", encapsulate(phase[32:]), req[:97]))
	if !bytes.Equal(req[97:], mac[:]) {
		return nil, ErrLink
	}
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	y := ephemeral.PublicKey().Bytes()
	xy, err := ephemeral.ECDH(x)
	if err != nil {
		return nil, err
	}
	secret := bytes.Join([][]byte{xy, xb, req[:96], y, []byte(protocol), ver}, nil)
	verify := sha3.Sum256(ntorInput("verify", secret))
	seed := sha3.Sum256(ntorInput("key_seed", secret))
	key := sha3.SumSHAKE256(ntorInput("kdf_final", seed[:]), 124)
	s.Keys = [92]byte(key[32:])
	forward, _ := aes.NewCipher(key[72:88])
	reverse, _ := aes.NewCipher(key[88:104])
	s.Read = cipher.NewCTR(forward, make([]byte, 16))
	s.Write = cipher.NewCTR(reverse, make([]byte, 16))
	msg := []byte{0}
	cryptMessage(key, msg)
	auth := sha3.Sum256(ntorInput("auth_final", verify[:], req[:64], y, req[64:96], mac[:], encapsulate(msg), []byte(protocol), []byte("Server")))
	return bytes.Join([][]byte{y, auth[:], msg}, nil), nil
}

func Simulate(conn *tls.Conn, peers [3]Synthetic, mode string, cancel context.CancelFunc, control func(*tls.Conn, [4]byte, [3]Synthetic) error) error {
	return simulate(conn, peers, mode, cancel, nil, control)
}

func simulate(conn *tls.Conn, peers [3]Synthetic, mode string, cancel context.CancelFunc, candidates []Synthetic, control func(*tls.Conn, [4]byte, [3]Synthetic) error) error {
	var id [4]byte
	for i := range 3 {
		if i == 1 && mode == "directory" {
			return control(conn, id, peers)
		}
		if i == 1 && mode == "guard-only" {
			var extra [1]byte
			n, err := conn.Read(extra[:])
			if n != 0 || err == nil {
				return ErrLink
			}
			return nil
		}
		var cell [514]byte
		_, err := io.ReadFull(conn, cell[:])
		if err != nil {
			return err
		}
		var req []byte
		if i == 0 {
			id = [4]byte(cell[:])
			req = cell[9:138]
		} else {
			if mode == "stall" {
				cancel()
				return ErrLink
			}
			if cell[4] != 9 || [4]byte(cell[:]) != id {
				return ErrLink
			}
			body := cell[5:]
			for j := range i {
				peers[j].Read.XORKeyStream(body, body)
			}
			digest := [4]byte(body[5:9])
			clear(body[5:9])
			sum := sha1.Sum(append(bytes.Clone(peers[i-1].Keys[:20]), body...))
			if digest != [4]byte(sum[:]) || body[0] != 14 || binary.BigEndian.Uint16(body[9:]) != 198 {
				return ErrLink
			}
			spec := body[11:80]
			if i == 2 {
				for _, candidate := range candidates {
					if candidate.Hop.Identity == [20]byte(spec[11:31]) {
						peers[i] = candidate
						break
					}
				}
			}
			h := peers[i].Hop
			if !bytes.Equal(spec[:3], []byte{3, 0, 6}) || !bytes.Equal(spec[3:7], h.Endpoint.Addr().AsSlice()) || binary.BigEndian.Uint16(spec[7:9]) != h.Endpoint.Port() ||
				!bytes.Equal(spec[9:11], []byte{2, 20}) || [20]byte(spec[11:31]) != h.Identity || !bytes.Equal(spec[31:33], []byte{3, 32}) ||
				[32]byte(spec[33:65]) != h.Ed25519 || !bytes.Equal(spec[65:], []byte{0, 3, 0, 129}) {
				return ErrLink
			}
			req = body[80:209]
		}
		response, err := peers[i].answer(req)
		if err != nil {
			return err
		}
		reply := [514]byte{4: 11, 6: 65}
		copy(reply[:4], id[:])
		if i == 0 {
			copy(reply[7:], response)
			if mode == "first" {
				reply[7] ^= 1
			}
		} else {
			reply[4] = 3
			body := reply[5:]
			clear(body)
			body[0] = 15
			body[10] = 67
			body[12] = 65
			copy(body[13:], response)
			if mode == "proof" {
				body[45] ^= 1
			}
			sum := sha1.Sum(append(bytes.Clone(peers[i-1].Keys[20:40]), body...))
			copy(body[5:9], sum[:])
			for j := i - 1; j >= 0; j-- {
				peers[j].Write.XORKeyStream(body, body)
			}
			if mode == "padding" && i == 2 {
				body[508] ^= 1
			}
			if mode == "early" {
				reply[4] = 9
			}
		}
		_, err = conn.Write(reply[:])
		if err != nil {
			return err
		}
	}
	if control != nil {
		return control(conn, id, peers)
	}
	return nil
}
