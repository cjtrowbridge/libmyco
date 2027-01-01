// Require a mutually authenticated device before a one-block exchange.
// The only stream endpoint is virtual onion port 4001, with no address.
package channel

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"io"
	"net"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/ipfs"
)

const blockPort = ":4001\x00"

// This adapter is private to one short TLS session on an onion circuit.
// Data never passes through the underlying link without relay framing.
type blockStream struct {
	net.Conn
	circuit                 *Circuit
	tail                    []byte
	readCells, writtenCells int
	deadline                time.Time
}

func (s *blockStream) SetDeadline(when time.Time) error {
	if when.IsZero() || when.After(s.deadline) {
		when = s.deadline
	}
	return s.Conn.SetDeadline(when)
}

func (s *blockStream) Close() error {
	return s.circuit.link.Close()
}

func (s *blockStream) Write(data []byte) (int, error) {
	s.writtenCells += (len(data) + 497) / 498
	if s.writtenCells >= 50 {
		return 0, ErrLink
	}
	err := s.circuit.writeData(1, data)
	if err != nil {
		return 0, err
	}
	return len(data), nil
}

func (s *blockStream) Read(dst []byte) (int, error) {
	if len(s.tail) == 0 {
		s.readCells++
		if s.readCells >= 50 {
			return 0, ErrLink
		}
		c := s.circuit
		cmd, id, part, err := receiveRelay(c.link.conn, c.id, c.layers)
		if err != nil || cmd != 2 || id != 1 || len(part) == 0 {
			return 0, ErrLink
		}
		s.tail = part
	}
	n := copy(dst, s.tail)
	s.tail = s.tail[n:]
	return n, nil
}

func (c *Circuit) openBlock(server bool) error {
	conn := c.link.conn
	if server {
		cmd, id, data, err := receiveRelay(conn, c.id, c.layers)
		if err != nil || id != 1 || cmd != 1 || string(data) != blockPort {
			return ErrLink
		}
		return sendRelay(conn, c.id, c.layers, 1, 4, nil)
	}
	err := sendRelay(conn, c.id, c.layers, 1, 1, []byte(blockPort))
	if err != nil {
		return err
	}
	cmd, id, _, err := receiveRelay(conn, c.id, c.layers)
	if err != nil || cmd != 4 || id != 1 {
		return ErrLink
	}
	return nil
}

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

func (c *Circuit) blockSession(ctx context.Context, peer BlockPeer, server bool, work func(io.ReadWriter) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.layers) != 4 || server && c.role != 36 || !server && c.role != 37 {
		return ErrLink
	}
	c.role = 0
	return c.once(ctx, func() error {
		stream := &blockStream{Conn: c.link.conn, circuit: c, deadline: time.Now().Add(15 * time.Second)}
		if c.openBlock(server) != nil {
			return ErrLink
		}
		conn, err := ipfs.Authenticate(ctx, stream, peer.Host, peer.Expected, server)
		if err != nil {
			return ErrLink
		}
		return work(conn)
	})
}

func (c *Circuit) RequestBlock(ctx context.Context, peer BlockPeer, request []byte) ([]byte, error) {
	if len(request) != 45 {
		return nil, ErrLink
	}
	var reply []byte
	err := c.blockSession(ctx, peer, false, func(conn io.ReadWriter) error {
		_, err := conn.Write(request)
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
	return c.blockSession(ctx, peer, true, func(conn io.ReadWriter) error {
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
