// Terminate relay service requests only on two existing onion circuits.
// Limit clients to one preauthorized, ordered Tox TCP transaction.
package channel

import (
	"context"
	"io"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/tox"
)

const chatPort = ":33445\x00"

func (c *Circuit) chatStream(ctx context.Context, work func(io.ReadWriter) error) error {
	if !c.mu.TryLock() {
		return ErrLink
	}
	defer c.mu.Unlock()
	if len(c.layers) != 4 || c.role != 36 {
		return ErrLink
	}
	c.role = 0
	return c.once(ctx, func() error {
		if c.openPort(true, chatPort) != nil {
			return ErrLink
		}
		return work(&shortStream{Conn: c.link.conn, circuit: c, deadline: time.Now().Add(15 * time.Second)})
	})
}

// RelayPair binds two inbound circuits to a reciprocal pair of DHT keys.
func RelayPair(ctx context.Context, a, b *Circuit, secret [32]byte, peers [2][32]byte, mode tox.Exchange) error {
	if a == nil || b == nil || a == b {
		return ErrLink
	}
	return a.chatStream(ctx, func(first io.ReadWriter) error {
		return b.chatStream(ctx, func(second io.ReadWriter) error {
			return mode.Pair([2]io.ReadWriter{first, second}, secret, peers)
		})
	})
}

// RelayText exchanges one handshake and six encrypted replies. The step
// function authenticates each packet and releases only Tox relay frames.
func (r *Route) RelayText(ctx context.Context, c *Circuit, relay [32]byte, hello []byte, step func([]byte) ([]byte, error)) error {
	return r.relay(ctx, c, relay, hello, tox.Text, step)
}

func (r *Route) relay(ctx context.Context, c *Circuit, relay [32]byte, hello []byte, mode tox.Exchange, step func([]byte) ([]byte, error)) error {
	if mode.Packets() == 0 || len(hello) != 128 || step == nil {
		return ErrLink
	}
	return r.client(ctx, c, chatPort, relay, func(stream *shortStream) error {
		return relayFrames(stream, hello, mode, step)
	})
}

func relayFrames(stream io.ReadWriter, hello []byte, mode tox.Exchange, step func([]byte) ([]byte, error)) error {
	_, err := stream.Write(hello)
	if err != nil {
		return ErrLink
	}
	var reply [96]byte
	_, err = io.ReadFull(stream, reply[:])
	if err != nil {
		return ErrLink
	}
	frame := reply[:]
	for i := range 3 + mode.Packets() {
		if i != 0 {
			frame, err = tox.ReadFrame(stream)
			if err != nil {
				return ErrLink
			}
		}
		out, err := step(frame)
		if err != nil || len(out) > 1419 {
			return ErrLink
		}
		if len(out) > 0 {
			_, err = stream.Write(out)
			if err != nil {
				return ErrLink
			}
		}
	}
	return nil
}
