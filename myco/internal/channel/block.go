// Exchange a single short block over a dedicated joined onion circuit.
// No destination, TCP listener, HTTP access or general stream API.
package channel

import "context"

const blockPort = ":4001\x00"

// RequestBlock returns an untrusted frame for CID verification by the caller.
func (c *Circuit) RequestBlock(ctx context.Context, request []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.layers) != 4 || c.role != 37 || len(request) != 45 {
		return nil, ErrLink
	}
	c.role = 0
	var reply []byte
	err := c.once(ctx, func() error {
		var err error
		reply, err = c.requestStream(request, false)
		if err != nil || len(reply) == 0 {
			return ErrLink
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return reply, nil
}

// ServeBlock requires a locally scoped grant lookup. A miss closes the
// circuit without disclosing whether a local copy exists.
func (c *Circuit) ServeBlock(ctx context.Context, lookup func(context.Context, []byte) ([]byte, error)) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.layers) != 4 || c.role != 36 || lookup == nil {
		return ErrLink
	}
	c.role = 0
	return c.once(ctx, func() error {
		conn := c.link.conn
		cmd, id, data, err := receiveRelay(conn, c.id, c.layers)
		if err != nil || id == 0 || cmd != 1 || string(data) != blockPort {
			return ErrLink
		}
		err = sendRelay(conn, c.id, c.layers, id, 4, nil)
		if err != nil {
			return ErrLink
		}
		cmd, stream, request, err := receiveRelay(conn, c.id, c.layers)
		if err != nil || stream != id || cmd != 2 || len(request) != 45 {
			return ErrLink
		}
		reply, err := lookup(ctx, request)
		if err != nil || len(reply) == 0 || len(reply) > maxReply {
			return ErrLink
		}
		err = c.writeData(id, reply)
		if err != nil {
			return err
		}
		return sendRelay(conn, c.id, c.layers, id, 3, []byte{6})
	})
}
