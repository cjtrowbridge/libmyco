// One locally authorized routing query on a dedicated onion circuit.
// Neither side can turn a referral into an automatic connection.
package myco

import (
	"context"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/ipfs"
)

// runRouting offers the local routing cache only to the pinned device.
// It cannot serve a content block or ask an upstream peer on a miss.
func (n *Node) runRouting(ctx context.Context, unlock serviceKey, docs map[[32]byte][]byte, open torlink.GuardStream, device []byte, reader string) error {
	peer, err := n.blockPeer(ctx, device, reader)
	if err != nil {
		return err
	}
	defer clear(peer.Host)
	resources := torlink.Resources{Peer: peer, Routing: true, Native: n.RoutingReply}
	return n.runPublication(ctx, unlock, docs, open, resources)
}

// visit sends the lookup's own request only to the independently approved
// pending contact. A transport failure leaves the attempt for explicit
// handling by the caller. Successful responses pass through normal checks.
func (l *Lookup) visit(ctx context.Context, device []byte, approved Introduction, contact *torlink.Contact, docs map[[32]byte][]byte, open torlink.GuardStream) (LookupStep, error) {
	if !l.mu.TryLock() {
		return LookupStep{}, ErrRouting
	}
	defer l.mu.Unlock()
	if l.owner == nil || l.visited || l.done || l.pending == (Provider{}) || l.pending.PeerID != approved.Identity || l.pending.Onion != approved.Onion {
		return LookupStep{}, ErrRouting
	}
	end := l.deadline
	for _, entry := range l.peers {
		if entry.peer == l.pending && entry.expires < end.Unix() {
			end = time.Unix(entry.expires, 0)
		}
	}
	if !time.Now().Before(end) {
		return LookupStep{}, ErrExpired
	}
	ctx, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	l.visited = true
	reply, err := l.owner.exchangeIPFS(ctx, device, approved, contact, docs, open, l.epoch, ipfs.Kademlia, l.request)
	if err != nil {
		return LookupStep{}, err
	}
	return l.next(ctx, l.pending, reply)
}
