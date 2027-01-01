// Use a locally approved router and a separate pinned admission session.
// Store no advertisement until the sender, publisher and root all agree.
package myco

import (
	"bytes"
	"context"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
)

func (n *Node) runRegistration(ctx context.Context, unlock serviceKey, docs map[[32]byte][]byte, open torlink.GuardStream, device []byte, sender, name string) error {
	_, err := nameKey(name)
	if err != nil {
		return err
	}
	peer, err := n.blockPeer(ctx, device, sender)
	if err != nil {
		return err
	}
	defer clear(peer.Host)
	// The handler runs only after mutual TLS checks this pinned public key.
	authenticated := AccountID(peer.Expected).Name()
	local := torlink.Resources{Peer: peer, Register: func(ctx context.Context, claim, value []byte) error {
		_, signed, err := readValue(putValue, name, value)
		if err != nil {
			return err
		}
		return n.RememberProvider(ctx, name, authenticated, Advertisement{Signed: signed, Message: claim})
	}}
	return n.runPublication(ctx, unlock, docs, open, local)
}

func (n *Node) announce(ctx context.Context, name string, device, onion []byte, router Introduction, contact *torlink.Contact, docs map[[32]byte][]byte, open torlink.GuardStream) error {
	if !hint(router, time.Now().Unix()) {
		return ErrIntroduction
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(router.Expires, 0))
	defer cancel()
	ad, err := n.Advertise(ctx, name, device, onion)
	if err != nil {
		return err
	}
	peer, err := n.blockPeer(ctx, device, router.Identity)
	if err != nil {
		return err
	}
	defer clear(peer.Host)
	n.mu.Lock()
	epoch := n.directory
	n.mu.Unlock()
	identity, _ := onionKey(router.Onion)
	c, sub, err := n.transport.Connect(ctx, epoch, docs, identity, contact, open)
	if err != nil {
		return err
	}
	defer c.Close()
	key, _ := valueKey(name)
	value := valueMessage(putValue, key, ad.Signed)
	return c.Announce(ctx, sub, peer, ad.Message, value, func() bool {
		p, err := n.SharedPublication(ctx, name)
		return err == nil && !p.Archived && bytes.Equal(p.Signed, ad.Signed)
	})
}
