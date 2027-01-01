// Register two isolated introductions and schedule descriptor uploads.
// The private stream source knows only the selected primary guard index.
package myco

import (
	"context"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

func (n *Node) serviceEpoch(ctx context.Context, local []byte) (*directory.Consensus, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.serving(ctx)
	if err != nil {
		return nil, err
	}
	if !n.current(n.directory, time.Now()) {
		return nil, ErrDirectory
	}
	key, _, err := n.onionState(ctx, local)
	clear(key)
	return n.directory, err
}

// startService returns ownership of the registrations only after signing.
// Keep the returned publication alive across partial upload failures.
func (n *Node) startService(ctx context.Context, local []byte, docs map[[32]byte][]byte, open torlink.GuardStream) (*torlink.Publication, error) {
	epoch, err := n.serviceEpoch(ctx, local)
	if err != nil {
		return nil, err
	}
	guard, pair, err := n.transport.Introductions(epoch, docs)
	if err != nil {
		return nil, err
	}
	var intros [2]*torlink.Circuit
	var batch *torlink.Publication
	defer func() {
		if batch == nil {
			for _, c := range intros {
				if c != nil {
					c.Close()
				}
			}
		}
	}()
	for i, endpoint := range pair {
		err = ctx.Err()
		if err != nil {
			return nil, err
		}
		conn, err := n.transport.Acquire(ctx, epoch, guard, open)
		if err != nil {
			return nil, err
		}
		intros[i], err = n.transport.Build(ctx, conn, epoch, guard, endpoint, docs)
		if err != nil {
			return nil, err
		}
		_, err = intros[i].Register(ctx)
		if err != nil {
			return nil, err
		}
	}
	batch, err = n.preparePublication(ctx, local, docs, intros)
	return batch, err
}

// serveDocument consumes a prepared primary circuit. Resolve the
// local sharing decision when the request arrives, never at publication time.
func (n *Node) serveDocument(ctx context.Context, batch *torlink.Publication, slot int, meeting *torlink.Circuit, docs map[[32]byte][]byte) error {
	defer meeting.Close()
	err := n.transport.Join(ctx, batch, slot, meeting, docs)
	if err != nil {
		return err
	}
	return meeting.ServeFeed(ctx, func(ctx context.Context, target string) ([]byte, bool) {
		doc, err := n.PublicDocument(ctx, "GET", target)
		if err != nil {
			return nil, false
		}
		return doc.Body, doc.MediaType == "text/xsl; charset=utf-8"
	})
}

// readHints authenticates the expected subcredential independently of the
// returned XML. Parsing does not install routes or authorize connections.
func readHints(ctx context.Context, client *torlink.Circuit, expected [32]byte) ([]Introduction, error) {
	defer client.Close()
	body, err := client.PeerFeed(ctx, expected)
	if err != nil {
		return nil, err
	}
	return ParseIntroductions(body)
}

// discoverPeers reads one locally selected onion. No returned hint can
// initiate another read. Retain contact only for this reader and address.
func (n *Node) discoverPeers(ctx context.Context, address string, contact *torlink.Contact, docs map[[32]byte][]byte, open torlink.GuardStream) ([]Introduction, error) {
	key, ok := onionKey(address)
	if !ok {
		return nil, ErrIntroduction
	}
	n.mu.Lock()
	epoch := n.directory
	err := n.serving(ctx)
	n.mu.Unlock()
	if err != nil {
		return nil, err
	}
	client, expected, err := n.transport.Connect(ctx, epoch, docs, key, contact, open)
	if err != nil {
		return nil, err
	}
	return readHints(ctx, client, expected)
}
