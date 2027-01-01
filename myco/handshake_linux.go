// Exchange Tox net_crypto cookies and authenticate ephemeral session keys.
// All packet transitions run under the owning node lock and require consent.
package myco

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/nacl/secretbox"
)

var ErrSession = errors.New("myco: invalid or inactive Tox session")

type session struct {
	relay    *routeState
	group    *Group
	file     *transfer
	nextFile uint16
	delivery
	remoteDHT, temporary, cookieKey, shared [32]byte
	echo                                    [8]byte
	send, receive                           [24]byte
	expires                                 time.Time
	stage                                   byte
	handle                                  *ToxSession
}

// ToxSession identifies one approved, isolated net_crypto exchange.
// Pass packets through the verified Tox transport only. Close on interruption.
type ToxSession struct {
	node        *Node
	owner, peer [32]byte
}

func (c *chat) endSession(peer [32]byte) {
	s := c.sessions[peer]
	if s != nil {
		if s.group != nil && !s.group.retired {
			s.group.retired = true
			for _, p := range s.group.peers {
				if p.peer != peer && c.sessions[p.peer] != nil && c.sessions[p.peer].group == s.group {
					c.endSession(p.peer)
				}
			}
		}
		if s.relay != nil {
			s.relay.clear()
		}
		s.releaseFile()
		clear(s.pending)
		*s = session{}
		delete(c.sessions, peer)
	}
}

func (h *ToxSession) Close() error {
	n := h.node
	n.mu.Lock()
	defer n.mu.Unlock()
	c := n.chats[h.owner]
	if c != nil && c.sessions[h.peer] != nil && c.sessions[h.peer].handle == h {
		c.endSession(h.peer)
	}
	return nil
}

func public(secret [32]byte) [32]byte {
	priv, _ := ecdh.X25519().NewPrivateKey(secret[:])
	return [32]byte(priv.PublicKey().Bytes())
}

func validExchange(secret, other [32]byte) bool {
	priv, _ := ecdh.X25519().NewPrivateKey(secret[:])
	pub, _ := ecdh.X25519().NewPublicKey(other[:])
	shared, err := priv.ECDH(pub)
	clear(shared)
	return err == nil
}

// ToxDHTKey returns an ephemeral routing key independent of the long-term ID.
// Locking the identity ends this key's lifetime.
func (n *Node) ToxDHTKey(ctx context.Context, owner string) ([32]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return [32]byte{}, err
	}
	id, err := toxKey(owner)
	if err != nil {
		return [32]byte{}, err
	}
	c := n.chats[id]
	if c == nil || toxAddress(id, c.nospam) != strings.ToUpper(owner) {
		return [32]byte{}, ErrLocked
	}
	if c.dht == [32]byte{} {
		rand.Read(c.dht[:])
	}
	return public(c.dht), nil
}

// OpenToxSession requires both peers' routing keys to have been provisioned.
// It never resolves an address, starts a worker or dials a peer.
func (n *Node) OpenToxSession(ctx context.Context, owner, peer string, remoteDHT [32]byte, initiate bool) (*ToxSession, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	c, id, key, err := n.contact(ctx, owner, peer)
	if err != nil {
		return nil, err
	}
	if n.suspended {
		return nil, ErrSuspended
	}
	if c.contacts[key] != Approved {
		return nil, ErrContact
	}
	if c.dht == [32]byte{} || remoteDHT == key || remoteDHT == public(c.dht) || !validExchange(c.dht, remoteDHT) {
		return nil, ErrSession
	}
	now := time.Now()
	for p, active := range c.sessions {
		if !now.Before(active.expires) {
			c.endSession(p)
		}
	}
	if c.sessions[key] != nil || len(c.sessions) >= 16 {
		return nil, ErrSession
	}
	if c.sessions == nil {
		c.sessions = make(map[[32]byte]*session)
	}
	h := &ToxSession{n, id, key}
	s := &session{remoteDHT: remoteDHT, expires: now.Add(15 * time.Second), stage: 24, handle: h}
	if initiate {
		s.stage = 0
	}
	rand.Read(s.temporary[:])
	rand.Read(s.cookieKey[:])
	rand.Read(s.receive[:])
	c.sessions[key] = s
	return h, nil
}

func (h *ToxSession) active(ctx context.Context) (*chat, *session, error) {
	n := h.node
	err := n.check(ctx)
	if err != nil {
		return nil, nil, err
	}
	c := n.chats[h.owner]
	if c == nil || c.contacts[h.peer] != Approved {
		return nil, nil, ErrContact
	}
	s := c.sessions[h.peer]
	if s == nil || s.handle != h {
		return nil, nil, ErrSession
	}
	if !time.Now().Before(s.expires) {
		c.endSession(h.peer)
		return nil, nil, ErrSession
	}
	return c, s, nil
}

func nonce() [24]byte {
	var n [24]byte
	rand.Read(n[:])
	return n
}

func (s *session) cookie(now time.Time) []byte {
	n := nonce()
	data := binary.BigEndian.AppendUint64(nil, uint64(now.Unix()))
	data = append(data, s.handle.peer[:]...)
	data = append(data, s.remoteDHT[:]...)
	return secretbox.Seal(n[:], data, &n, &s.cookieKey)
}

func (s *session) hello(c *chat, cookie []byte, now time.Time) []byte {
	n := nonce()
	header := append([]byte{26}, cookie...)
	header = append(header, n[:]...)
	pub := public(s.temporary)
	hash := sha512.Sum512(cookie)
	body := append(bytes.Clone(s.receive[:]), pub[:]...)
	body = append(body, hash[:]...)
	body = append(body, s.cookie(now)...)
	return box.Seal(header, body, &n, &s.handle.peer, &c.secret)
}

func (s *session) accept(c *chat, packet []byte, now time.Time) ([]byte, error) {
	if len(packet) != 385 || packet[0] != 26 {
		return nil, ErrSession
	}
	cookie := packet[1:113]
	cn := [24]byte(cookie)
	fields, ok := secretbox.Open(nil, cookie[24:], &cn, &s.cookieKey)
	if !ok || [32]byte(fields[8:]) != s.handle.peer || [32]byte(fields[40:]) != s.remoteDHT {
		return nil, ErrSession
	}
	stamp := int64(binary.BigEndian.Uint64(fields))
	if stamp > now.Unix() || now.Unix()-stamp > 15 {
		return nil, ErrSession
	}
	n := [24]byte(packet[113:])
	body, ok := box.Open(nil, packet[137:], &n, &s.handle.peer, &c.secret)
	if !ok || [64]byte(body[56:]) != sha512.Sum512(cookie) {
		return nil, ErrSession
	}
	remote := [32]byte(body[24:])
	if remote == public(s.temporary) || remote == s.handle.peer || remote == s.remoteDHT || !validExchange(s.temporary, remote) || bytes.Equal(body[:20], s.receive[:20]) {
		return nil, ErrSession
	}
	var reply []byte
	if s.stage == 26 {
		reply = s.hello(c, body[120:], now)
	}
	s.send = [24]byte(body)
	box.Precompute(&s.shared, &remote, &s.temporary)
	clear(s.temporary[:])
	clear(s.cookieKey[:])
	s.stage = 27
	s.expires = now.Add(5 * time.Minute)
	return reply, nil
}

// Handshake consumes the next packet exactly once. Start the initiator
// with nil. A nil final response awaits encrypted data confirmation.
func (h *ToxSession) Handshake(ctx context.Context, packet []byte) ([]byte, error) {
	h.node.mu.Lock()
	defer h.node.mu.Unlock()
	c, s, err := h.active(ctx)
	if err != nil {
		return nil, err
	}
	if s.relay != nil {
		return nil, ErrSession
	}
	return s.handshake(c, packet)
}

func (s *session) handshake(c *chat, packet []byte) ([]byte, error) {
	h := s.handle
	switch s.stage {
	case 0:
		if len(packet) != 0 {
			return nil, ErrSession
		}
		rand.Read(s.echo[:])
		s.stage = 25
		return cookieRequest(h.owner, s.remoteDHT, c.dht, s.echo, nonce()), nil
	case 24:
		if len(packet) != 145 || packet[0] != 24 || [32]byte(packet[1:]) != s.remoteDHT {
			return nil, ErrSession
		}
		n := [24]byte(packet[33:])
		data, ok := box.Open(nil, packet[57:], &n, &s.remoteDHT, &c.dht)
		if !ok || [32]byte(data) != h.peer {
			return nil, ErrSession
		}
		s.stage = 26
		n = nonce()
		return box.Seal(append([]byte{25}, n[:]...), append(s.cookie(time.Now()), data[64:]...), &n, &s.remoteDHT, &c.dht), nil
	case 25:
		if len(packet) != 161 || packet[0] != 25 {
			return nil, ErrSession
		}
		n := [24]byte(packet[1:])
		data, ok := box.Open(nil, packet[25:], &n, &s.remoteDHT, &c.dht)
		if !ok || [8]byte(data[112:]) != s.echo {
			return nil, ErrSession
		}
		s.stage = 28
		return s.hello(c, data[:112], time.Now()), nil
	case 26, 28:
		return s.accept(c, packet, time.Now())
	}
	return nil, ErrSession
}

func cookieRequest(owner, remote, dht [32]byte, echo [8]byte, n [24]byte) []byte {
	key := public(dht)
	header := append([]byte{24}, key[:]...)
	header = append(header, n[:]...)
	var data [72]byte
	copy(data[:], owner[:])
	copy(data[64:], echo[:])
	return box.Seal(header, data[:], &n, &remote, &dht)
}
