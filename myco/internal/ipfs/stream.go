// Negotiate one short libp2p application stream on a supplied connection.
// Disable fallback. A peer cannot select another protocol or open a second stream.
package ipfs

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"io"
	"net"
	"time"
)

const (
	Bitswap  = "/ipfs/bitswap/1.2.0"
	Kademlia = "/ipfs/kad/1.0.0"
	maxFrame = 20 << 10
)

func agree(c io.ReadWriter, server bool, protocol string) error {
	for _, name := range []string{"/multistream/1.0.0", protocol} {
		frame := append([]byte{byte(len(name) + 1)}, name...)
		frame = append(frame, '\n')
		for i := range 2 {
			if (i == 0) == server {
				var raw [32]byte
				_, err := io.ReadFull(c, raw[:1])
				if err != nil || raw[0] != frame[0] {
					return ErrPeer
				}
				_, err = io.ReadFull(c, raw[1:len(frame)])
				if err != nil || !bytes.Equal(raw[:len(frame)], frame) {
					return ErrPeer
				}
			} else {
				n, err := c.Write(frame)
				if err != nil || n != len(frame) {
					return ErrPeer
				}
			}
		}
	}
	return nil
}

// Only Yamux stream 1 is supported. Both peers remain below the default
// flow-control window. A frame budget also bounds fragmented headers.
type single struct {
	conn              io.ReadWriter
	server            bool
	sent, received    int
	remaining         int
	started, finished bool
}

func (s *single) Write(raw []byte) (int, error) {
	if len(raw) == 0 || len(raw) > maxFrame || s.sent >= 8 {
		return 0, ErrPeer
	}
	head := make([]byte, 12, 12+len(raw))
	head[7] = 1
	if s.sent == 0 {
		head[3] = 1
		if s.server {
			head[3] = 2
		}
	}
	binary.BigEndian.PutUint32(head[8:], uint32(len(raw)))
	s.sent++
	n, err := s.conn.Write(append(head, raw...))
	if err != nil || n != 12+len(raw) {
		return 0, ErrPeer
	}
	return len(raw), nil
}

func (s *single) next() error {
	for s.received < 8 && !s.finished {
		s.received++
		var head [12]byte
		_, err := io.ReadFull(s.conn, head[:])
		if err != nil || head[0] != 0 || head[1] > 1 || binary.BigEndian.Uint32(head[4:]) != 1 {
			return ErrPeer
		}
		flags := binary.BigEndian.Uint16(head[2:])
		var start uint16
		if !s.started {
			start = 2
			if s.server {
				start = 1
			}
		}
		if flags&^4 != start {
			return ErrPeer
		}
		s.started = true
		s.finished = flags&4 != 0
		size := binary.BigEndian.Uint32(head[8:])
		if head[1] == 1 {
			continue
		}
		if size > maxFrame {
			return ErrPeer
		}
		if size != 0 {
			s.remaining = int(size)
			return nil
		}
	}
	return ErrPeer
}

func (s *single) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if s.remaining == 0 && s.next() != nil {
		return 0, ErrPeer
	}
	n, err := s.conn.Read(dst[:min(s.remaining, len(dst))])
	s.remaining -= n
	return n, err
}

// Negotiate is restricted to the two application profiles. The owner must
// retain the outer deadline and close the dedicated circuit on return.
func Negotiate(ctx context.Context, c net.Conn, host ed25519.PrivateKey, key [32]byte, server bool, protocol string) (io.ReadWriter, error) {
	if ctx.Err() != nil || protocol != Bitswap && protocol != Kademlia {
		return nil, ErrPeer
	}
	stop := context.AfterFunc(ctx, func() {
		c.Close()
	})
	defer stop()
	deadline := time.Now().Add(10 * time.Second)
	if c.SetDeadline(deadline) != nil || agree(c, server, "/tls/1.0.0") != nil {
		return nil, ErrPeer
	}
	secured, err := Authenticate(ctx, c, host, key, server)
	if err != nil || c.SetDeadline(deadline) != nil || agree(secured, server, "/yamux/1.0.0") != nil {
		return nil, ErrPeer
	}
	stream := &single{conn: secured, server: server}
	if agree(stream, server, protocol) != nil || ctx.Err() != nil {
		return nil, ErrPeer
	}
	return stream, nil
}
