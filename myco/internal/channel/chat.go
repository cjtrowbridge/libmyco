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

func (c *Circuit) chatStream(ctx context.Context, server bool, work func(io.ReadWriter) error) error {
	if !c.mu.TryLock() {
		return ErrLink
	}
	defer c.mu.Unlock()
	if len(c.layers) != 4 || server && c.role != 36 || !server && c.role != 37 {
		return ErrLink
	}
	c.role = 0
	return c.once(ctx, func() error {
		if c.openPort(server, chatPort) != nil {
			return ErrLink
		}
		return work(&shortStream{Conn: c.link.conn, circuit: c, deadline: time.Now().Add(15 * time.Second)})
	})
}

// RelayPair binds two inbound circuits to a reciprocal pair of DHT keys.
func RelayPair(ctx context.Context, a, b *Circuit, secret [32]byte, peers [2][32]byte) error {
	if a == nil || b == nil || a == b {
		return ErrLink
	}
	return a.chatStream(ctx, true, func(first io.ReadWriter) error {
		return b.chatStream(ctx, true, func(second io.ReadWriter) error {
			return tox.Pair([2]io.ReadWriter{first, second}, secret, peers)
		})
	})
}

// RelayText exchanges one handshake and six encrypted replies. The step
// function authenticates each packet and releases only Tox relay frames.
func (c *Circuit) RelayText(ctx context.Context, hello []byte, step func([]byte) ([]byte, error)) error {
	if len(hello) != 128 || step == nil {
		return ErrLink
	}
	return c.chatStream(ctx, false, func(stream io.ReadWriter) error {
		return relayFrames(stream, hello, step)
	})
}

func relayFrames(stream io.ReadWriter, hello []byte, step func([]byte) ([]byte, error)) error {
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
	for i := range 7 {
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
