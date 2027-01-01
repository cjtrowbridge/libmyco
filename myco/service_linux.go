// Register two isolated introductions and schedule descriptor uploads.
// The private stream source knows only the selected primary guard index.
package myco

import (
	"context"
	"net"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

type guardStream func(context.Context, int) (net.Conn, error)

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
func (n *Node) startService(ctx context.Context, local []byte, docs map[[32]byte][]byte, open guardStream) (*torlink.Publication, error) {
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
		conn, err := open(ctx, guard)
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

// serveDocument consumes a pre-established rendezvous circuit. Resolve the
// local sharing decision when the request arrives, never at publication time.
func (n *Node) serveDocument(ctx context.Context, batch *torlink.Publication, slot int, meeting *torlink.Circuit) error {
	defer meeting.Close()
	err := n.transport.Join(ctx, batch, slot, meeting)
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
