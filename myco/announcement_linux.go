// Read one Tox onion data response for a locally approved friend.
// Only the authenticated routing key may leave this decoder. No node
// address, relay referral or incoming packet starts network work.
package myco

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/tox"
	"golang.org/x/crypto/nacl/box"
)

type announcement struct {
	secret [32]byte
	until  time.Time
	last   map[[32]byte]uint64
}

// A short-lived return key belongs to one unlocked Tox identity.
// Only a local operation can rotate it. Old envelopes then fail to open.
func (n *Node) announcementKey(ctx context.Context, owner, peer string) ([32]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	c, _, friend, err := n.contact(ctx, owner, peer)
	if err != nil || n.suspended || c.contacts[friend] != Approved {
		return [32]byte{}, ErrContact
	}
	now := time.Now()
	if !now.Before(c.announce.until) {
		c.announce = announcement{until: now.Add(5 * time.Minute), last: make(map[[32]byte]uint64)}
		rand.Read(c.announce.secret[:])
	}
	return public(c.announce.secret), nil
}

// The authenticated counter belongs to the sender under this return key.
// Never advance it on an invalid packet. A subsequent session must still
// authenticate the remote contact independently.
func (n *Node) announcedRoute(ctx context.Context, owner, peer string, packet []byte) ([32]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	var empty [32]byte
	c, id, friend, err := n.contact(ctx, owner, peer)
	if err != nil || n.suspended || c.contacts[friend] != Approved || !time.Now().Before(c.announce.until) {
		return empty, ErrContact
	}
	// 57 header, two 16-byte tags, sender identity and 41-byte key packet.
	const fixed = 57 + 2*box.Overhead + 32 + 41
	if len(packet) < fixed+39 || len(packet) > fixed+204 || packet[0] != 0x86 {
		return empty, ErrSession
	}
	nonce, temp := [24]byte(packet[1:]), [32]byte(packet[25:])
	if !tox.Canonical(temp) || !validExchange(c.announce.secret, temp) {
		return empty, ErrSession
	}
	outer, ok := box.Open(nil, packet[57:], &nonce, &temp, &c.announce.secret)
	defer clear(outer)
	if !ok || [32]byte(outer) != friend {
		return empty, ErrSession
	}
	inner, ok := box.Open(nil, outer[32:], &nonce, &friend, &c.secret)
	defer clear(inner)
	if !ok || inner[0] != 0x9c || !packedHints(inner[41:]) {
		return empty, ErrSession
	}
	counter := binary.BigEndian.Uint64(inner[1:])
	route := [32]byte(inner[9:])
	if counter <= c.announce.last[friend] || route == id || route == friend || !tox.Canonical(route) || !validExchange(c.secret, route) || c.dht != empty && route == public(c.dht) {
		return empty, ErrSession
	}
	c.announce.last[friend] = counter
	return route, nil
}

// Only check framing. Never interpret the packed addresses as destinations.
func packedHints(raw []byte) bool {
	for range 4 {
		size := 39
		switch raw[0] {
		case 2, 130:
		case 10, 138:
			size = 51
		default:
			return false
		}
		if len(raw) < size {
			return false
		}
		raw = raw[size:]
		if len(raw) == 0 {
			return true
		}
	}
	return false
}
