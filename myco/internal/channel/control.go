// Register one ephemeral introduction key or reserve a rendezvous cookie.
// A dedicated circuit takes only one role and exposes no relay commands.
package channel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"time"
)

// Register establishes an introduction point. The returned public key is
// service-specific metadata for a future authenticated service descriptor.
func (c *Circuit) Register(ctx context.Context) ([32]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.intro || c.role != 0 || len(c.layers) != 3 {
		return [32]byte{}, ErrLink
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return [32]byte{}, ErrLink
	}
	defer clear(priv)
	msg := append([]byte{2, 0, 32}, pub...)
	msg = append(msg, 0)
	mac := sha3.Sum256(append(encapsulate(c.nonce[:]), msg...))
	msg = append(msg, mac[:]...)
	sig := ed25519.Sign(priv, append([]byte("Tor establish-intro cell v1"), msg...))
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(sig)))
	msg = append(msg, sig...)
	reply, err := c.control(ctx, 32, 38, msg)
	if err != nil {
		return [32]byte{}, err
	}
	if !acknowledged(reply) {
		c.link.Close()
		return [32]byte{}, ErrLink
	}
	c.registered = [32]byte(pub)
	return [32]byte(pub), nil
}

func acknowledged(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	count := data[0]
	data = data[1:]
	for range count {
		if len(data) < 2 || int(data[1])+2 > len(data) {
			return false
		}
		data = data[2+int(data[1]):]
	}
	return len(data) == 0
}

// Reserve generates one private rendezvous cookie. Return it only after
// receiving an authenticated acknowledgement from the last relay.
func (c *Circuit) Reserve(ctx context.Context) ([20]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.rend || c.role != 0 || len(c.layers) != 3 {
		return [20]byte{}, ErrLink
	}
	var cookie [20]byte
	rand.Read(cookie[:])
	_, err := c.control(ctx, 33, 39, cookie[:])
	if err != nil {
		return [20]byte{}, err
	}
	c.cookie = cookie
	return cookie, nil
}

func (c *Circuit) control(ctx context.Context, command, ack byte, data []byte) ([]byte, error) {
	err := ctx.Err()
	if err != nil {
		return nil, err
	}
	if command != 0 {
		c.role = command
	}
	defer clear(c.nonce[:])
	conn := c.link.conn
	err = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err != nil {
		c.link.Close()
		return nil, ErrLink
	}
	stop := context.AfterFunc(ctx, func() {
		c.link.Close()
	})
	reply, err := relayExchange(conn, c.id, c.layers, command, ack, data)
	stopped := stop()
	if err != nil || !stopped || ctx.Err() != nil || conn.SetDeadline(time.Time{}) != nil {
		c.link.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrLink
	}
	return reply, nil
}
