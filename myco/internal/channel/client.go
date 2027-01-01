// Initiate only a pinned protocol transaction on a dedicated Tor circuit.
// No incoming stream can invoke this path. No DNS, sockets or forwarding.
package channel

import (
	"context"
	"net/netip"
	"time"
)

// openRemote requests a stream from an existing third-party Tor exit.
// Refuse optimistic data, address changes and missing IPv4 confirmations.
func (r *Route) openRemote(c *Circuit) error {
	if r.peer.Hostname != "" {
		err := sendRelay(c.link.conn, c.id, c.layers, 3, 11, []byte(r.peer.Hostname+"\x00"))
		if err != nil {
			return ErrLink
		}
		cmd, id, data, err := receiveRelay(c.link.conn, c.id, c.layers)
		if err != nil || cmd != 12 || id != 3 || len(data) != 10 || data[0] != 4 || data[1] != 4 || netip.AddrFrom4([4]byte(data[2:])) != r.peer.IPv4 {
			return ErrLink
		}
	}
	host := r.peer.IPv4.String()
	err := sendRelay(c.link.conn, c.id, c.layers, 1, 1, []byte(host+r.port))
	if err != nil {
		return ErrLink
	}
	cmd, id, data, err := receiveRelay(c.link.conn, c.id, c.layers)
	if err != nil || cmd != 4 || id != 1 || len(data) != 8 || netip.AddrFrom4([4]byte(data)) != r.peer.IPv4 {
		return ErrLink
	}
	return nil
}

func (r *Route) client(ctx context.Context, c *Circuit, port string, key [32]byte, work func(*shortStream) error) error {
	if c == nil || !c.mu.TryLock() {
		return ErrLink
	}
	defer c.mu.Unlock()
	return r.attempt(ctx, c, port, key, func() error {
		c.role = 1
		deadline := r.expires
		if !r.peer.Pinned && c.validUntil.Before(deadline) {
			deadline = c.validUntil
		}
		limited, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		return c.once(limited, func() error {
			var err error
			if r.peer.Pinned {
				err = c.openPort(false, r.port)
			} else {
				err = r.openRemote(c)
			}
			if err != nil {
				return ErrLink
			}
			return work(&shortStream{Conn: c.link.conn, circuit: c, deadline: time.Now().Add(15 * time.Second)})
		})
	})
}
