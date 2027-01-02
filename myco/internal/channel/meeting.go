// Complete client and service rendezvous on separate authenticated circuits.
// Only the two endpoints install the additional end-to-end relay layer.
package channel

import (
	"context"
	"crypto/sha3"
)

// Deliver uses a fresh client introduction circuit and always retires it.
func (c *Circuit) Deliver(ctx context.Context, raw []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.intro || c.role != 0 || len(c.layers) != 3 || len(raw) != introductionSize {
		return ErrLink
	}
	defer c.link.Close()
	ack, err := c.control(ctx, 34, 40, raw)
	if err != nil {
		return err
	}
	if len(ack) < 3 || ack[0] != 0 || ack[1] != 0 || !acknowledged(ack[2:]) {
		return ErrLink
	}
	return nil
}

// Receive accepts an untrusted introduction only on a registered circuit.
// Nothing in the returned bytes can authorize a connection.
func (c *Circuit) Receive(ctx context.Context) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.role != 32 || len(c.layers) != 3 {
		return nil, ErrLink
	}
	raw, err := c.control(ctx, 0, 35, nil)
	if err != nil {
		return nil, err
	}
	if len(raw) < 246 || len(raw) > introductionSize {
		return nil, ErrLink
	}
	return raw, nil
}

func virtual(keys sessionKeys, service bool) layer {
	l := layer{stream(keys[64:96]), stream(keys[96:]), sha3.New256(), sha3.New256()}
	l.sent.Write(keys[:32])
	l.received.Write(keys[32:64])
	if service {
		l.forward, l.backward = l.backward, l.forward
		l.sent, l.received = l.received, l.sent
	}
	clear(keys[:])
	return l
}

// Join checks the client's request against the independently established
// service path. Never create a path from unverified remote data.
func (c *Circuit) Join(ctx context.Context, s *Service, raw []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.rend || c.role != 0 || len(c.layers) != 3 {
		return ErrLink
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	response, keys, err := s.Accept(raw, c.endpoint)
	if err != nil {
		return err
	}
	defer clear(keys[:])
	return c.confirmMeeting(ctx, response, keys)
}

func (c *Circuit) confirmMeeting(ctx context.Context, response [84]byte, keys sessionKeys) error {
	defer clear(keys[:])
	_, err := c.control(ctx, 36, 0, response[:])
	if err != nil {
		return err
	}
	c.layers = append(c.layers, virtual(keys, true))
	return nil
}

// Request binds a client meeting to the terminal where Reserve succeeded.
func (c *Circuit) Request(o Offer) (*Meeting, []byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.role != 33 || len(c.layers) != 3 {
		return nil, nil, ErrLink
	}
	m, raw, err := Introduce(o, c.endpoint, c.cookie)
	if err == nil {
		m.circuit = c
		clear(c.cookie[:])
		c.role = 37
	}
	return m, raw, err
}

// Await installs a client layer only after verifying the expected proof.
func (c *Circuit) Await(ctx context.Context, m *Meeting) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if m == nil || m.circuit != c || c.role != 37 || len(c.layers) != 3 {
		return ErrLink
	}
	data, err := c.control(ctx, 0, 37, nil)
	if err != nil {
		return err
	}
	// Some rendezvous relays preserve the legacy 148-byte handshake slot.
	if len(data) == 148 {
		data = data[:64]
	}
	keys, err := m.Finish(data)
	if err != nil {
		c.link.Close()
		return err
	}
	c.layers = append(c.layers, virtual(keys, false))
	c.onion = m.offer.Subcredential
	clear(keys[:])
	return nil
}
