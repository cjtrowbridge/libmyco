// Authenticate a single prearranged Tox TCP pair over existing streams.
// Never dial, resolve, route by address or accept out-of-band packets.
package tox

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/nacl/secretbox"
)

var ErrRelay = errors.New("tox: invalid or interrupted relay exchange")

type link struct {
	shared        [32]byte
	send, receive [24]byte
}

func public(secret [32]byte) [32]byte {
	k, _ := ecdh.X25519().NewPrivateKey(secret[:])
	return [32]byte(k.PublicKey().Bytes())
}

// Canonical requires a unique field encoding for an identity pin.
func Canonical(key [32]byte) bool {
	if key[31] >= 128 {
		return false
	}
	high := key[31] == 127 && key[0] >= 237
	for _, v := range key[1:31] {
		high = high && v == 255
	}
	return !high
}

func valid(secret, other [32]byte) bool {
	if secret == [32]byte{} || !Canonical(other) || other == public(secret) {
		return false
	}
	k, _ := ecdh.X25519().NewPrivateKey(secret[:])
	p, _ := ecdh.X25519().NewPublicKey(other[:])
	raw, err := k.ECDH(p)
	clear(raw)
	return err == nil
}

func hello(secret, other, temp [32]byte, base, nonce [24]byte, client bool) []byte {
	var raw []byte
	if client {
		key := public(secret)
		raw = append(raw, key[:]...)
	}
	raw = append(raw, nonce[:]...)
	eph := public(temp)
	payload := append(eph[:], base[:]...)
	return box.Seal(raw, payload, &nonce, &other, &secret)
}

func (l *link) accept(secret, other, temp [32]byte, raw []byte) error {
	if len(raw) != 96 || !valid(secret, other) {
		return ErrRelay
	}
	nonce := [24]byte(raw)
	payload, ok := box.Open(nil, raw[24:], &nonce, &other, &secret)
	if !ok {
		return ErrRelay
	}
	remote := [32]byte(payload)
	l.receive = [24]byte(payload[32:])
	if !valid(temp, remote) || l.receive == l.send {
		return ErrRelay
	}
	box.Precompute(&l.shared, &remote, &temp)
	return nil
}

func increment(n *[24]byte) {
	for i := 23; i >= 0; i-- {
		n[i]++
		if n[i] != 0 {
			return
		}
	}
}

func (l *link) seal(plain []byte) []byte {
	head := binary.BigEndian.AppendUint16(nil, uint16(len(plain)+16))
	raw := secretbox.Seal(head, plain, &l.send, &l.shared)
	increment(&l.send)
	return raw
}

func (l *link) open(raw []byte) ([]byte, error) {
	if len(raw) < 19 || len(raw) > 1419 || int(binary.BigEndian.Uint16(raw)) != len(raw)-2 {
		return nil, ErrRelay
	}
	plain, ok := secretbox.Open(nil, raw[2:], &l.receive, &l.shared)
	if !ok {
		return nil, ErrRelay
	}
	increment(&l.receive)
	return plain, nil
}

// Exchange fixes the extra packet pairs locally before registration.
// Fourteen full chunks consume the receiving arm's remaining 42 cells.
type Exchange byte

const (
	Text      Exchange = 0
	File      Exchange = 1
	MaxChunks          = 14
)

func (m Exchange) Packets() byte {
	if m > MaxChunks {
		return 0
	}
	return 4 + byte(m)
}

// Client carries one route, bound to the expected relay and peer DHT keys.
type Client struct {
	mode Exchange
	link
	relay, peer, temp            [32]byte
	stage, route, sent, received byte
}

func (m Exchange) Start(secret, relay, peer [32]byte) (*Client, []byte, error) {
	if m > MaxChunks || relay == peer || !valid(secret, relay) || !valid(secret, peer) {
		return nil, nil, ErrRelay
	}
	c := &Client{mode: m, relay: relay, peer: peer}
	rand.Read(c.temp[:])
	rand.Read(c.send[:])
	var n [24]byte
	rand.Read(n[:])
	return c, hello(secret, relay, c.temp, c.send, n, true), nil
}

// Advance takes the handshake response, route assignment and notification
// in that order. The caller destroys this state on any error.
func (c *Client) Advance(secret [32]byte, raw []byte) ([]byte, error) {
	switch c.stage {
	case 0:
		err := c.accept(secret, c.relay, c.temp, raw)
		clear(c.temp[:])
		if err != nil {
			return nil, err
		}
		c.stage = 1
		return c.seal(append([]byte{0}, c.peer[:]...)), nil
	case 1:
		plain, err := c.open(raw)
		if err != nil || len(plain) != 34 || plain[0] != 1 || plain[1] < 16 || [32]byte(plain[2:]) != c.peer {
			return nil, ErrRelay
		}
		c.route = plain[1]
		c.stage = 2
		return nil, nil
	case 2:
		plain, err := c.open(raw)
		if err != nil || !bytes.Equal(plain, []byte{2, c.route}) {
			return nil, ErrRelay
		}
		c.stage = 3
		return nil, nil
	}
	return nil, ErrRelay
}

func packet(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	switch raw[0] {
	case 24:
		return len(raw) == 145
	case 25:
		return len(raw) == 161
	case 26:
		return len(raw) == 385
	case 27:
		return len(raw) >= 28 && len(raw) <= 1400
	}
	return false
}

func (c *Client) Wrap(raw []byte) ([]byte, error) {
	if c.stage != 3 || c.sent >= c.mode.Packets() || !packet(raw) {
		return nil, ErrRelay
	}
	c.sent++
	return c.seal(append([]byte{c.route}, raw...)), nil
}

func (c *Client) Unwrap(raw []byte) ([]byte, error) {
	if c.stage != 3 || c.received >= c.mode.Packets() {
		return nil, ErrRelay
	}
	plain, err := c.open(raw)
	if err != nil || plain[0] != c.route || !packet(plain[1:]) {
		return nil, ErrRelay
	}
	c.received++
	return plain[1:], nil
}

// ReadFrame caps allocation before reading the encrypted payload.
func ReadFrame(r io.Reader) ([]byte, error) {
	var head [2]byte
	_, err := io.ReadFull(r, head[:])
	size := int(binary.BigEndian.Uint16(head[:]))
	if err != nil || size < 17 || size > 1417 {
		return nil, ErrRelay
	}
	raw := make([]byte, size+2)
	copy(raw, head[:])
	_, err = io.ReadFull(r, raw[2:])
	if err != nil {
		return nil, ErrRelay
	}
	return raw, nil
}

func send(w io.Writer, raw []byte) error {
	n, err := w.Write(raw)
	if err != nil || n != len(raw) {
		return ErrRelay
	}
	return nil
}

func (l *link) register(conn io.ReadWriter, secret, expected, peer [32]byte) error {
	var raw [128]byte
	_, err := io.ReadFull(conn, raw[:])
	if err != nil || [32]byte(raw[:]) != expected {
		return ErrRelay
	}
	var temp [32]byte
	var nonce [24]byte
	rand.Read(temp[:])
	defer clear(temp[:])
	rand.Read(nonce[:])
	rand.Read(l.send[:])
	err = l.accept(secret, expected, temp, raw[32:])
	if err != nil {
		return err
	}
	err = send(conn, hello(secret, expected, temp, l.send, nonce, false))
	if err != nil {
		return err
	}
	frame, err := ReadFrame(conn)
	if err != nil {
		return err
	}
	request, err := l.open(frame)
	if err != nil || len(request) != 33 || request[0] != 0 || [32]byte(request[1:]) != peer {
		return ErrRelay
	}
	return send(conn, l.seal(append([]byte{1, 16}, peer[:]...)))
}

// Pair requires two independently authorized streams with deadlines. Only
// the locally selected text or bounded file budget is available.
// The caller owns both streams and closes both on return.
func (m Exchange) Pair(streams [2]io.ReadWriter, secret [32]byte, peers [2][32]byte) error {
	if m > MaxChunks || peers[0] == peers[1] {
		return ErrRelay
	}
	var links [2]link
	defer clear(links[:])
	for i, conn := range streams {
		err := links[i].register(conn, secret, peers[i], peers[1-i])
		if err != nil {
			return err
		}
	}
	for i, conn := range streams {
		err := send(conn, links[i].seal([]byte{2, 16}))
		if err != nil {
			return err
		}
	}
	for i := range int(m.Packets()) * 2 {
		code := byte(27)
		if i < 4 {
			code = [4]byte{24, 25, 26, 26}[i]
		}
		from := i % 2
		frame, err := ReadFrame(streams[from])
		if err != nil {
			return err
		}
		data, err := links[from].open(frame)
		if err != nil || data[0] != 16 || !packet(data[1:]) || data[1] != code {
			return ErrRelay
		}
		err = send(streams[1-from], links[1-from].seal(data))
		if err != nil {
			return err
		}
	}
	return nil
}

// AllowedPair validates both routing pins before the relay publishes.
func AllowedPair(secret [32]byte, peers [2][32]byte) bool {
	defer clear(secret[:])
	return peers[0] != peers[1] && valid(secret, peers[0]) && valid(secret, peers[1])
}
