// Require a mutually authenticated device before one Bitswap or Kademlia request.
// Service streams require an empty address. Clients use a pinned route.
package channel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"io"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/ipfs"
)

const blockPort = ":4001\x00"

func readFrame(r io.Reader) ([]byte, error) {
	var head [3]byte
	for i := range head {
		_, err := io.ReadFull(r, head[i:i+1])
		if err != nil {
			return nil, ErrLink
		}
		size, n := binary.Uvarint(head[:i+1])
		if n == 0 {
			continue
		}
		if size == 0 || size > uint64(maxReply-n) || i > 0 && head[i] == 0 {
			return nil, ErrLink
		}
		frame := make([]byte, n+int(size))
		copy(frame, head[:n])
		_, err = io.ReadFull(r, frame[n:])
		if err != nil {
			return nil, ErrLink
		}
		return frame, nil
	}
	return nil, ErrLink
}

type BlockPeer struct {
	Host     ed25519.PrivateKey
	Expected [32]byte
}

// Resources are supplied only by the local owner. A missing handler
// disables the corresponding virtual port. Both native protocols use
// the same port and must be selected independently of the wire request.
type Resources struct {
	Document Lookup
	Peer     BlockPeer
	Native   func(context.Context, []byte) ([]byte, error)
	Routing  bool
	Register func(context.Context, []byte, []byte) error
}

// FetchIPFS binds one approved device to its authenticated onion meeting.
// The route cannot be changed to public TCP.
func (c *Circuit) FetchIPFS(ctx context.Context, onion [32]byte, peer BlockPeer, protocol string, request []byte) ([]byte, error) {
	r, err := plan(LocalPeer{Key: peer.Expected, Onion: onion, Pinned: true}, blockPort)
	if err != nil {
		return nil, err
	}
	return r.request(ctx, c, peer, protocol, request)
}

func (r *Route) RequestBlock(ctx context.Context, c *Circuit, peer BlockPeer, request []byte) ([]byte, error) {
	return r.request(ctx, c, peer, ipfs.Bitswap, request)
}

func (r *Route) Query(ctx context.Context, c *Circuit, peer BlockPeer, request []byte) ([]byte, error) {
	return r.request(ctx, c, peer, ipfs.Kademlia, request)
}

func query(protocol string, request []byte) bool {
	if protocol == ipfs.Bitswap {
		return len(request) == 45
	}
	return protocol == ipfs.Kademlia && (len(request) == 49 && bytes.HasPrefix(request, []byte("\x30\x08\x01\x12\x2c/ipns/\x00\x24\x08\x01\x12\x20")) ||
		len(request) == 39 && bytes.HasPrefix(request, []byte("\x26\x08\x03\x12\x22\x12\x20")))
}

func (r *Route) request(ctx context.Context, c *Circuit, peer BlockPeer, protocol string, request []byte) ([]byte, error) {
	if !query(protocol, request) {
		return nil, ErrLink
	}
	var reply []byte
	err := r.client(ctx, c, blockPort, peer.Expected, func(stream *shortStream) error {
		conn, err := ipfs.Negotiate(ctx, stream, peer.Host, peer.Expected, false, protocol)
		if err != nil {
			return ErrLink
		}
		_, err = conn.Write(request)
		if err != nil {
			return ErrLink
		}
		reply, err = readFrame(conn)
		return err
	})
	if err != nil {
		return nil, err
	}
	return reply, nil
}

func (c *Circuit) ServeBlock(ctx context.Context, peer BlockPeer, lookup func(context.Context, []byte) ([]byte, error)) error {
	return c.serve(ctx, Resources{Peer: peer, Native: lookup})
}

func (c *Circuit) ServeQuery(ctx context.Context, peer BlockPeer, lookup func(context.Context, []byte) ([]byte, error)) error {
	return c.serve(ctx, Resources{Peer: peer, Native: lookup, Routing: true})
}

func (c *Circuit) serveIPFS(ctx context.Context, local Resources) error {
	protocol := ipfs.Bitswap
	if local.Routing || local.Register != nil {
		protocol = ipfs.Kademlia
	}
	stream := &shortStream{Conn: c.link.conn, circuit: c, deadline: time.Now().Add(15 * time.Second)}
	conn, err := ipfs.Negotiate(ctx, stream, local.Peer.Host, local.Peer.Expected, true, protocol)
	if err != nil {
		return ErrLink
	}
	if local.Register != nil {
		return local.acceptListing(ctx, conn)
	}
	var request [49]byte
	_, err = io.ReadFull(conn, request[:1])
	size := int(request[0]) + 1
	if err != nil || size > len(request) {
		return ErrLink
	}
	_, err = io.ReadFull(conn, request[1:size])
	if err != nil || !query(protocol, request[:size]) {
		return ErrLink
	}
	reply, err := local.Native(ctx, request[:size])
	if err != nil || len(reply) == 0 || len(reply) > maxReply {
		return ErrLink
	}
	_, err = conn.Write(reply)
	if err != nil {
		return ErrLink
	}
	return nil
}
