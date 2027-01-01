// Extend a dedicated client circuit over its existing in-memory TLS link.
// Authenticate replies only from the current terminal relay.
package channel

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"hash"
	"io"
	"net"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

type layer struct {
	forward, backward cipher.Stream
	sent, received    hash.Hash
}

func stream(key []byte) cipher.Stream {
	block, _ := aes.NewCipher(key)
	return cipher.NewCTR(block, make([]byte, aes.BlockSize))
}

func newLayer(keys material) layer {
	l := layer{stream(keys[40:56]), stream(keys[56:72]), sha1.New(), sha1.New()}
	l.sent.Write(keys[:20])
	l.received.Write(keys[20:40])
	return l
}

// Build takes ownership of an isolated stream. No address is dialed here.
// Reject an expired path even if the last exchange succeeds.
func Build(ctx context.Context, conn net.Conn, path directory.Path) (*Circuit, error) {
	return buildPath(ctx, conn, path, nil)
}

func buildPath(ctx context.Context, conn net.Conn, path directory.Path, retry *guardRetry) (*Circuit, error) {
	hops, err := path.Hops(time.Now())
	if err != nil {
		conn.Close()
		return nil, ErrLink
	}
	c, err := buildWithRetry(ctx, conn, hops, retry)
	if err != nil {
		return nil, err
	}
	_, err = path.Hops(time.Now())
	if err != nil {
		c.Close()
		return nil, ErrLink
	}
	c.validUntil = path.ValidUntil()
	return c, nil
}

func build(ctx context.Context, conn net.Conn, hops [3]directory.Hop) (*Circuit, error) {
	return buildWithRetry(ctx, conn, hops, nil)
}

func buildWithRetry(ctx context.Context, conn net.Conn, hops [3]directory.Hop, retry *guardRetry) (*Circuit, error) {
	c, err := buildFirst(ctx, conn, hops[0], retry)
	if err != nil {
		return nil, err
	}
	err = c.completePath(ctx, hops)
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func buildFirst(ctx context.Context, conn net.Conn, first directory.Hop, retry *guardRetry) (*Circuit, error) {
	link, err := Open(ctx, conn, first.Endpoint.Addr(), first.Ed25519)
	var c *Circuit
	if err == nil {
		c, err = link.Create(ctx, first.Ntor)
	}
	if err != nil {
		if retry != nil && ctx.Err() == nil {
			retry.failed(time.Now())
		}
		return nil, err
	}
	if retry != nil {
		*retry = guardRetry{}
	}
	c.layers = append(c.layers, newLayer(c.keys))
	clear(c.keys[:])
	c.endpoint = first
	return c, nil
}

func (c *Circuit) completePath(ctx context.Context, hops [3]directory.Hop) error {
	for _, next := range hops[1:] {
		err := c.extend(ctx, next)
		if err != nil {
			return err
		}
	}
	c.endpoint = hops[2]
	c.intro = hops[2].Introduction
	c.rend = hops[2].Rendezvous
	return nil
}

func (c *Circuit) extend(ctx context.Context, next directory.Hop) error {
	secret, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return ErrLink
	}
	state, err := begin(next.Ed25519, next.Ntor, secret)
	if err != nil {
		return ErrLink
	}
	defer state.discard()
	conn := c.link.conn
	if ctx.Err() != nil || conn.SetDeadline(time.Now().Add(15*time.Second)) != nil {
		return ErrLink
	}
	stop := context.AfterFunc(ctx, func() {
		c.link.Close()
	})
	keys, err := extendCell(conn, c.id, c.layers, next, state)
	stopped := stop()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || !stopped || conn.SetDeadline(time.Time{}) != nil {
		return ErrLink
	}
	c.layers = append(c.layers, newLayer(keys))
	copy(c.nonce[:], keys[72:])
	clear(keys[:])
	return nil
}

// An EXTEND2 includes the IPv4 OR endpoint, legacy fingerprint and Ed25519
// identity. Digest the complete padded relay payload before applying layers.
func extendCell(conn io.ReadWriter, id [4]byte, layers []layer, next directory.Hop, state *pending) (material, error) {
	data := specifiers(next)
	data = append(data, 0, 3, 0, 129)
	data = append(data, state.request[:]...)
	reply, err := relayExchange(conn, id, layers, 14, 15, data)
	if err != nil || len(reply) != 67 || binary.BigEndian.Uint16(reply) != 65 {
		return material{}, ErrLink
	}
	return state.finish(reply[2:])
}

func relayExchange(conn io.ReadWriter, id [4]byte, layers []layer, command, want byte, data []byte) ([]byte, error) {
	if command != 0 {
		err := sendRelay(conn, id, layers, 0, command, data)
		if err != nil {
			return nil, err
		}
	}
	if want == 0 {
		return nil, nil
	}
	cmd, streamID, reply, err := receiveRelay(conn, id, layers)
	if err != nil || cmd != want || streamID != 0 {
		return nil, ErrLink
	}
	return reply, nil
}

func sendRelay(conn io.Writer, id [4]byte, layers []layer, streamID uint16, command byte, data []byte) error {
	if len(data) > 498 {
		return ErrLink
	}
	var cell [514]byte
	body := cell[5:]
	last := layers[len(layers)-1]
	binary.BigEndian.PutUint16(body[3:5], streamID)
	cell[4] = 3
	cell[5] = command
	if command == 14 {
		cell[4] = 9
	}
	copy(cell[:4], id[:])

	copy(body[11:], data)
	binary.BigEndian.PutUint16(body[9:], uint16(len(data)))
	rand.Read(body[min(15+len(data), len(body)):])

	last.sent.Write(body)
	copy(body[5:9], last.sent.Sum(nil))
	for i := len(layers) - 1; i >= 0; i-- {
		layers[i].forward.XORKeyStream(body, body)
	}
	_, err := conn.Write(cell[:])
	return err
}

func receiveRelay(conn io.Reader, id [4]byte, layers []layer) (byte, uint16, []byte, error) {
	var cell [514]byte
	body := cell[5:]
	last := layers[len(layers)-1]
	_, err := io.ReadFull(conn, cell[:])
	if err != nil || [4]byte(cell[:4]) != id || cell[4] != 3 {
		return 0, 0, nil, ErrLink
	}
	// During extension the only accepted origin is the current last hop.
	// Any failure retires the entire circuit, including these digest states.
	for _, l := range layers {
		l.backward.XORKeyStream(body, body)
	}
	tag := [4]byte(body[5:9])
	clear(body[5:9])
	last.received.Write(body)
	if subtle.ConstantTimeCompare(tag[:], last.received.Sum(nil)[:4]) != 1 ||
		binary.BigEndian.Uint16(body[1:]) != 0 ||
		binary.BigEndian.Uint16(body[9:]) > 498 {
		return 0, 0, nil, ErrLink
	}
	return body[0], binary.BigEndian.Uint16(body[3:]), body[11 : 11+binary.BigEndian.Uint16(body[9:])], nil
}

func specifiers(next directory.Hop) []byte {
	data := []byte{3, 0, 6}
	data = append(data, next.Endpoint.Addr().AsSlice()...)
	data = binary.BigEndian.AppendUint16(data, next.Endpoint.Port())
	data = append(data, 2, 20)
	data = append(data, next.Identity[:]...)
	data = append(data, 3, 32)
	data = append(data, next.Ed25519[:]...)
	return data
}
