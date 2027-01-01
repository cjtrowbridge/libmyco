// Register or look up one Tox return key through two locally pinned paths.
// The callback represents a prepared path. Requests cannot choose its endpoint.
package myco

import (
	"bytes"
	"context"
	"crypto/rand"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/tox"
	"golang.org/x/crypto/nacl/box"
)

type announcementPaths struct {
	pins  [2][32]byte
	query func(context.Context, int, []byte) ([]byte, error)
}

func (c *chat) retireAnnouncement() {
	if c.queryCancel != nil {
		c.queryCancel()
	}
	c.announce = announcement{}
}

// A registration discloses our identity to each selected announcement
// node. Searching instead uses a fresh temporary key per path.
func (n *Node) returnKey(ctx context.Context, owner, peer string, paths announcementPaths, register bool) ([32]byte, error) {
	var empty [32]byte
	if paths.query == nil || paths.pins[0] == paths.pins[1] {
		return empty, ErrSession
	}
	n.mu.Lock()
	c, id, friend, err := n.contact(ctx, owner, peer)
	if err != nil || n.suspended || c.contacts[friend] != Approved || c.queryCancel != nil {
		n.mu.Unlock()
		return empty, ErrContact
	}
	for _, pin := range paths.pins {
		if pin == friend || pin == id || !tox.Canonical(pin) || !validExchange(c.secret, pin) {
			n.mu.Unlock()
			return empty, ErrSession
		}
	}
	ctx, c.queryCancel = context.WithTimeout(ctx, 15*time.Second)
	n.mu.Unlock()
	defer func() {
		n.mu.Lock()
		c.queryCancel()
		c.queryCancel = nil
		n.mu.Unlock()
	}()
	var result [32]byte
	if register {
		result, err = n.announcementKey(ctx, owner, peer)
		if err != nil {
			return empty, err
		}
	}
	for slot := range paths.pins {
		key, err := n.queryAnnouncement(ctx, c, friend, paths, slot, register, result)
		if err != nil || slot != 0 && key != result {
			return empty, ErrSession
		}
		result = key
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if ctx.Err() != nil || register && (!time.Now().Before(c.announce.until) || public(c.announce.secret) != result) {
		return empty, ErrSession
	}
	return result, nil
}

func (n *Node) queryAnnouncement(ctx context.Context, c *chat, friend [32]byte, paths announcementPaths, slot int, register bool, data [32]byte) ([32]byte, error) {
	var empty, shared, ping [32]byte
	defer clear(shared[:])
	pin := paths.pins[slot]
	var temp [32]byte
	defer clear(temp[:])
	if !register {
		rand.Read(temp[:])
		data = empty
	}
	n.mu.Lock()
	if ctx.Err() != nil {
		n.mu.Unlock()
		return empty, ErrSession
	}
	secret := &temp
	if register {
		secret = &c.secret
	}
	from := public(*secret)
	box.Precompute(&shared, &pin, secret)
	n.mu.Unlock()
	target := friend
	if register {
		target = from
	}
	// Only a first nonzero challenge can continue the loop.
	for {
		var nonce [24]byte
		var echo [8]byte
		rand.Read(nonce[:])
		rand.Read(echo[:])
		header := append([]byte{0x83}, nonce[:]...)
		header = append(header, from[:]...)
		body := append(ping[:], target[:]...)
		body = append(body, data[:]...)
		body = append(body, echo[:]...)
		packet := box.SealAfterPrecomputation(header, body, &nonce, &shared)
		if ctx.Err() != nil {
			return empty, ErrSession
		}
		reply, err := paths.query(ctx, slot, packet)
		if err != nil || ctx.Err() != nil || len(reply) < 82 || len(reply) > 286 || reply[0] != 0x84 || !bytes.Equal(reply[1:9], echo[:]) {
			return empty, ErrSession
		}
		responseNonce := [24]byte(reply[9:])
		answer, ok := box.OpenAfterPrecomputation(nil, reply[33:], &responseNonce, &shared)
		if !ok || len(answer) > 33 && !packedHints(answer[33:]) {
			return empty, ErrSession
		}
		value := [32]byte(answer[1:])
		switch {
		case register && answer[0] == 2:
			return data, nil
		case register && answer[0] == 0 && ping == empty && value != empty:
			ping = value
		case !register && answer[0] == 1 && value != friend && value != pin && tox.Canonical(value) && validExchange(temp, value):
			return value, nil
		default:
			return empty, ErrSession
		}
	}
}
