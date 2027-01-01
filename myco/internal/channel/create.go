// Bind one first-hop circuit to a dedicated authenticated link.
// Retire the link on failure. No relay forwarding or stream requests.
package channel

import (
	"context"

	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

// Link is a dedicated client connection. Do not copy or reuse it.
type Link struct {
	conn     *tls.Conn
	identity [32]byte
	used     atomic.Bool
}

// Circuit owns a dedicated client key schedule. No application stream exists.
type Circuit struct {
	registered  [32]byte
	onion       [32]byte
	validUntil  time.Time
	mu          sync.Mutex
	intro, rend bool
	role        byte
	cookie      [20]byte
	endpoint    directory.Hop
	nonce       [20]byte
	link        *Link
	id          [4]byte
	keys        material
	layers      []layer
}

func (l *Link) Close() error {
	return l.conn.NetConn().Close()
}

func (c *Circuit) Close() error {
	err := c.link.Close()
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.cookie[:])
	clear(c.nonce[:])
	clear(c.keys[:])
	clear(c.layers)
	c.layers = nil
	return err
}

// Create sends one CREATE2 with an externally authenticated ntor key.
// Only the matching CREATED2 response can establish this circuit.
func (l *Link) Create(ctx context.Context, onion [32]byte) (*Circuit, error) {
	if !l.used.CompareAndSwap(false, true) {
		return nil, ErrLink
	}
	secret, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		l.Close()
		return nil, ErrLink
	}
	return l.create(ctx, onion, secret)
}

func (l *Link) create(ctx context.Context, onion [32]byte, secret *ecdh.PrivateKey) (*Circuit, error) {
	state, err := begin(l.identity, onion, secret)
	if err != nil || ctx.Err() != nil || l.conn.SetDeadline(time.Now().Add(15*time.Second)) != nil {
		l.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrLink
	}
	defer state.discard()
	stop := context.AfterFunc(ctx, func() {
		l.Close()
	})
	var id [4]byte
	rand.Read(id[:])
	id[0] |= 128
	keys, err := createCell(l.conn, id, state)
	stopped := stop()
	if err != nil || !stopped || ctx.Err() != nil || l.conn.SetDeadline(time.Time{}) != nil {
		l.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrLink
	}
	return &Circuit{link: l, id: id, keys: keys}, nil
}

func createCell(stream io.ReadWriter, id [4]byte, p *pending) (material, error) {
	cell := [514]byte{4: 10, 6: 3, 8: 129}
	copy(cell[:4], id[:])
	copy(cell[9:], p.request[:])
	_, err := stream.Write(cell[:])
	if err != nil {
		return material{}, ErrLink
	}
	_, err = io.ReadFull(stream, cell[:])
	if err != nil || [4]byte(cell[:4]) != id || cell[4] != 11 || cell[5] != 0 || cell[6] != 65 {
		return material{}, ErrLink
	}
	return p.finish(cell[7:72])
}
