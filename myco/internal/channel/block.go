// Require a mutually authenticated device before a one-block exchange.
// Service streams require an empty address. Clients use a pinned route.
package channel

import (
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

func (c *Circuit) blockSession(ctx context.Context, peer BlockPeer, work func(io.ReadWriter) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.layers) != 4 || c.role != 36 {
		return ErrLink
	}
	c.role = 0
	return c.once(ctx, func() error {
		stream := &shortStream{Conn: c.link.conn, circuit: c, deadline: time.Now().Add(15 * time.Second)}
		if c.openPort(true, blockPort) != nil {
			return ErrLink
		}
		conn, err := ipfs.Negotiate(ctx, stream, peer.Host, peer.Expected, true, ipfs.Bitswap)
		if err != nil {
			return ErrLink
		}
		return work(conn)
	})
}

func (r *Route) RequestBlock(ctx context.Context, c *Circuit, peer BlockPeer, request []byte) ([]byte, error) {
	if len(request) != 45 {
		return nil, ErrLink
	}
	var reply []byte
	err := r.client(ctx, c, blockPort, peer.Expected, func(stream *shortStream) error {
		conn, err := ipfs.Negotiate(ctx, stream, peer.Host, peer.Expected, false, ipfs.Bitswap)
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
	if lookup == nil {
		return ErrLink
	}
	return c.blockSession(ctx, peer, func(conn io.ReadWriter) error {
		var request [45]byte
		_, err := io.ReadFull(conn, request[:])
		if err != nil {
			return ErrLink
		}
		reply, err := lookup(ctx, request[:])
		if err != nil || len(reply) == 0 || len(reply) > maxReply {
			return ErrLink
		}
		_, err = conn.Write(reply)
		if err != nil {
			return ErrLink
		}
		return nil
	})
}
