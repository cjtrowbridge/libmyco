// Fetch fixed directory documents on the current authenticated guard.
// Authenticate the directory separately before installing the returned bytes.
package channel

import (
	"context"
	"net"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

// Legacy fixed windows. The peer sent 50 more stream cells and, on
// alternate windows, 100 circuit cells. Requests fit in a single DATA cell.
func (c *Circuit) acknowledge(count int) error {
	conn := c.link.conn
	if count%100 == 0 {
		digest := c.layers[len(c.layers)-1].received.Sum(nil)
		tag := append([]byte{1, 0, 20}, digest[:20]...)
		err := sendRelay(conn, c.id, c.layers, 0, 5, tag)
		if err != nil {
			return err
		}
	}
	return sendRelay(conn, c.id, c.layers, 1, 5, nil)
}

// Consensus returns untrusted bytes only from the primary of an existing
// live epoch. No authority pins or signing certificates are learned here.
func (o *Owner) Consensus(ctx context.Context, epoch *directory.Consensus, docs map[[32]byte][]byte, open GuardStream) ([]byte, error) {
	return o.directoryDocument(ctx, epoch, docs, open, false)
}

// Certificates returns only untrusted records matching the independent roster.
func (o *Owner) Certificates(ctx context.Context, epoch *directory.Consensus, docs map[[32]byte][]byte, open GuardStream, pins []string) (map[string][]byte, error) {
	raw, err := o.directoryDocument(ctx, epoch, docs, open, true)
	if err != nil {
		return nil, err
	}
	return directory.CertificateBundle(raw, pins)
}

func (o *Owner) directoryDocument(ctx context.Context, epoch *directory.Consensus, docs map[[32]byte][]byte, open GuardStream, certificates bool) ([]byte, error) {
	o.mu.Lock()
	guard, err := o.guard(epoch)
	s := o.snapshot
	o.mu.Unlock()
	if err != nil || ctx.Err() != nil {
		return nil, ErrLink
	}
	_, err = s.GuardHop(time.Now(), guard, docs)
	if err != nil {
		return nil, ErrLink
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := o.Acquire(ctx, epoch, guard, open)
	if err != nil {
		return nil, err
	}
	c, err := o.Prepare(ctx, conn, epoch, guard, docs)
	if err != nil {
		return nil, err
	}
	return c.document(ctx, certificates)
}

func (c *Circuit) document(ctx context.Context, certificates bool) ([]byte, error) {
	defer c.Close()
	target, limit, cells := "/tor/status-vote/current/consensus-microdesc", 8<<20, 20000
	if certificates {
		target, limit, cells = "/tor/keys/all", 512<<10, 2048
	}
	var body []byte
	err := c.once(ctx, func() error {
		err := c.beginDirectory([]byte("GET " + target + " HTTP/1.0\r\n\r\n"))
		if err != nil {
			return err
		}
		raw, err := c.receiveBody(limit, cells)
		if err != nil {
			return err
		}
		body, err = boundedResponse(raw, limit)
		return err
	})
	if err != nil || len(body) == 0 {
		return nil, ErrLink
	}
	return body, nil
}

// DirectorySeed is provisioned locally, outside all incoming messages.
// The supplied isolated connection source takes no address or port.
type DirectorySeed struct {
	Hop    directory.Hop
	Stream func(context.Context) (net.Conn, error)
}

// Initial returns untrusted bytes. Only the existing consensus verifier
// can authorize a snapshot, choose guards or update a checkpoint.
func (seed DirectorySeed) Initial(ctx context.Context, pins []string) ([]byte, map[string][]byte, error) {
	if !seed.valid() {
		return nil, nil, ErrLink
	}
	get := func(certificates bool) ([]byte, error) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		conn, err := seed.Stream(ctx)
		if err != nil || conn == nil || ctx.Err() != nil {
			if conn != nil {
				conn.Close()
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, ErrLink
		}
		c, err := buildFirst(ctx, conn, seed.Hop, nil)
		if err != nil {
			return nil, err
		}
		return c.document(ctx, certificates)
	}
	doc, err := get(false)
	if err != nil {
		return nil, nil, err
	}
	raw, err := get(true)
	if err != nil {
		return nil, nil, err
	}
	certs, err := directory.CertificateBundle(raw, pins)
	if err != nil {
		return nil, nil, err
	}
	return doc, certs, nil
}

func (seed DirectorySeed) valid() bool {
	h := seed.Hop
	return h.Endpoint.Addr().Is4() && h.Endpoint.Port() != 0 && h.Ed25519 != [32]byte{} && h.Ntor != [32]byte{} && seed.Stream != nil
}
