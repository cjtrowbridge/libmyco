// Exchange a single locally selected block between two pinned devices.
// Service authorization is checked again after mutual authentication.
package myco

import (
	"context"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
)

func (n *Node) blockPeer(ctx context.Context, local []byte, expected string) (torlink.BlockPeer, error) {
	key, err := nameKey(expected)
	if err != nil || key == (AccountID{}) {
		return torlink.BlockPeer{}, ErrIntroduction
	}
	id, host, err := n.installation(ctx, local, deviceRecord, deviceHeader, false)
	if err != nil {
		return torlink.BlockPeer{}, err
	}
	if id == key {
		clear(host)
		return torlink.BlockPeer{}, ErrIntroduction
	}
	return torlink.BlockPeer{Host: host, Expected: key}, nil
}

// runBlocks explicitly shares one onion with the XML service. A caller
// approves the specific reader device and publication before starting.
func (n *Node) runBlocks(ctx context.Context, unlock serviceKey, docs map[[32]byte][]byte, open torlink.GuardStream, device []byte, reader, name string) error {
	_, err := n.SharedPublication(ctx, name)
	if err != nil {
		return err
	}
	peer, err := n.blockPeer(ctx, device, reader)
	if err != nil {
		return err
	}
	defer clear(peer.Host)
	resources := torlink.Resources{Document: n.lookupDocument, Peer: peer, Block: func(ctx context.Context, request []byte) ([]byte, error) {
		return n.BlockReply(ctx, name, request)
	}}
	return n.runPublication(ctx, unlock, docs, open, resources)
}

// fetchBlock requires local approval of both the complete destination
// and the expected CID. Parsed hints cannot invoke this path.
func (n *Node) fetchBlock(ctx context.Context, device []byte, source Introduction, cid string, contact *torlink.Contact, docs map[[32]byte][]byte, open torlink.GuardStream) error {
	if source.Protocol != "ipfs" || source.Port != providerPort || !source.valid(time.Now().Unix()) {
		return ErrIntroduction
	}
	request, err := BlockRequest(cid)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(source.Expires, 0))
	defer cancel()
	n.mu.Lock()
	epoch := n.directory
	err = n.serving(ctx)
	n.mu.Unlock()
	if err != nil {
		return err
	}
	peer, err := n.blockPeer(ctx, device, source.Identity)
	if err != nil {
		return err
	}
	defer clear(peer.Host)
	key, _ := onionKey(source.Onion)
	c, sub, err := n.transport.Connect(ctx, epoch, docs, key, contact, open)
	if err != nil {
		return err
	}
	defer c.Close()
	reply, err := c.FetchBlock(ctx, sub, peer, request)
	if err != nil {
		return err
	}
	return n.ImportBlockReply(ctx, cid, reply)
}
