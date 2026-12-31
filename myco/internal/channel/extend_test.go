// Act as three synthetic endpoints of an isolated circuit over one net.Pipe.
// Check both layered requests and send only fixed-format handshake replies.
package channel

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
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

type synthetic struct {
	hop         directory.Hop
	secret      *ecdh.PrivateKey
	keys        material
	read, write cipher.Stream
}

func endpoints(t *testing.T, identity ed25519.PrivateKey) ([3]synthetic, [3]directory.Hop) {
	var peers [3]synthetic
	var hops [3]directory.Hop
	for i, ip := range []string{"192.0.2.8:9001", "198.51.100.1:9002", "203.0.113.1:9003"} {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if i != 0 {
			identity = makeKey(t)
		}
		hops[i] = directory.Hop{Endpoint: netip.MustParseAddrPort(ip), Identity: [20]byte{byte(i + 1)}, Ed25519: pub(identity), Ntor: [32]byte(key.PublicKey().Bytes())}
		peers[i] = synthetic{hop: hops[i], secret: key}
	}
	return peers, hops
}

func (s *synthetic) answer(req []byte) ([]byte, error) {
	if !bytes.Equal(req[:32], s.hop.Ed25519[:]) || !bytes.Equal(req[32:64], s.hop.Ntor[:]) {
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
	s.keys = material(key[32:])
	forward, _ := aes.NewCipher(key[72:88])
	reverse, _ := aes.NewCipher(key[88:104])
	s.read = cipher.NewCTR(forward, make([]byte, 16))
	s.write = cipher.NewCTR(reverse, make([]byte, 16))
	msg := []byte{0}
	cryptMessage(key, msg)
	auth := sha3.Sum256(ntorInput("auth_final", verify[:], req[:64], y, req[64:96], mac[:], encapsulate(msg), []byte(protocol), []byte("Server")))
	return bytes.Join([][]byte{y, auth[:], msg}, nil), nil
}

func simulate(conn *tls.Conn, peers [3]synthetic, mode string, cancel context.CancelFunc, control func(*tls.Conn, [4]byte, [3]synthetic) error) error {
	var id [4]byte
	for i := range 3 {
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
				peers[j].read.XORKeyStream(body, body)
			}
			digest := [4]byte(body[5:9])
			clear(body[5:9])
			sum := sha1.Sum(append(bytes.Clone(peers[i-1].keys[:20]), body...))
			if digest != [4]byte(sum[:]) || body[0] != 14 || binary.BigEndian.Uint16(body[9:]) != 198 {
				return ErrLink
			}
			h := peers[i].hop
			spec := body[11:80]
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
			sum := sha1.Sum(append(bytes.Clone(peers[i-1].keys[20:40]), body...))
			copy(body[5:9], sum[:])
			for j := i - 1; j >= 0; j-- {
				peers[j].write.XORKeyStream(body, body)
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

func TestNET001ThreeHops(t *testing.T) {
	for _, mode := range []string{"success", "padding", "proof", "early", "stall", "first", "key", "link"} {
		t.Run(mode, func(t *testing.T) {
			identity := makeKey(t)
			peers, hops := endpoints(t, identity)
			leaf := makeLeaf(t)
			data := greeting(proof(t, identity, leaf.Certificate[0]))
			client, remote := net.Pipe()
			defer remote.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				err := server(remote, leaf, data, func(conn *tls.Conn) error {
					return simulate(conn, peers, mode, cancel, nil)
				})
				if err != nil {
					remote.Close()
				}
				done <- err
			}()
			if mode == "key" {
				hops[1].Ntor = [32]byte{}
			}
			if mode == "link" {
				hops[0].Ed25519[0] ^= 1
			}
			var circuit *Circuit
			var err error
			if mode == "success" || mode == "early" {
				circuit, err = Build(ctx, client, signedPath(t, hops))
			} else {
				circuit, err = build(ctx, client, hops)
			}
			serverErr := <-done
			if mode == "success" {
				if err != nil || serverErr != nil || len(circuit.layers) != 3 {
					t.Fatal("incomplete circuit", err, serverErr)
				}
				circuit.Close()
			} else if err == nil || circuit != nil {
				t.Fatal("bad circuit accepted")
			}
		})
	}
}

func TestNET003NoPath(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, hops := endpoints(t, makeKey(t))
	empty := Circuit{link: &Link{}}
	if empty.extend(ctx, hops[1]) != ErrLink {
		t.Fatal("accepted canceled extension")
	}
	c, r := net.Pipe()
	defer r.Close()
	_, err := Build(t.Context(), c, directory.Path{})
	if err != ErrLink {
		t.Fatal("missing path accepted")
	}
	_, err = extendCell(c, [4]byte{}, []layer{newLayer(material{})}, directory.Hop{}, &pending{})
	if err != ErrLink {
		t.Fatal("closed connection")
	}
}
