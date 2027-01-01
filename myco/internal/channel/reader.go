// Handle one short, local XML request on a service rendezvous circuit.
// No listener, TCP forwarding, proxy mode, arbitrary port or remote fetch.
package channel

import (
	"bufio"
	"bytes"
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const maxHeader = 8192
const maxReply = 20 << 10

// Lookup must select a previously approved local document. Style indicates
// the controlled XSLT leaf. Absent or unapproved data returns an empty body.
type Lookup func(context.Context, string) (body []byte, style bool)

func response(ctx context.Context, request []byte, lookup Lookup) []byte {
	const empty = "HTTP/1.1 404 Not Found\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Length: 0\r\n\r\n"
	if len(request) > maxHeader || bytes.Index(request, []byte("\r\n\r\n")) != len(request)-4 || len(request) < 4 {
		return []byte(empty)
	}
	r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(request)))
	if err != nil || r.Method != "GET" || r.ProtoMajor != 1 || r.ProtoMinor > 1 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 ||
		r.URL.IsAbs() || r.RequestURI != "/peers" && !strings.HasPrefix(r.RequestURI, "/ipns/") || len(r.RequestURI) > 160 || r.Header.Get("Upgrade") != "" {
		return []byte(empty)
	}
	body, style := lookup(ctx, r.RequestURI)
	if len(body) == 0 || len(body) > maxReply {
		return []byte(empty)
	}
	return append([]byte(xmlHeader(len(body), style)), body...)
}

func xmlHeader(size int, style bool) string {
	media := "application/xml"
	if style {
		media = "text/xsl"
	}
	return "HTTP/1.1 200 OK\r\nConnection: close\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nContent-Type: " + media + "; charset=utf-8\r\nContent-Length: " + strconv.Itoa(size) + "\r\n\r\n"
}

// ServeFeed consumes the service circuit. Stay below the first stream-level
// flow-control threshold. Require a dedicated onion stream on virtual port 80.
func (c *Circuit) ServeFeed(ctx context.Context, lookup Lookup) error {
	return c.serve(ctx, Resources{Document: lookup})
}

func (c *Circuit) serve(ctx context.Context, local Resources) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.role != 36 || len(c.layers) != 4 || local.Document == nil && local.Native == nil {
		return ErrLink
	}
	c.role = 0
	return c.once(ctx, func() error {
		return c.acceptRequest(ctx, local)
	})
}

func (c *Circuit) once(ctx context.Context, work func() error) error {
	defer c.link.Close()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	conn := c.link.conn
	err := conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err != nil {
		return ErrLink
	}
	stop := context.AfterFunc(ctx, func() {
		c.link.Close()
	})
	defer stop()
	err = work()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func (c *Circuit) acceptRequest(ctx context.Context, local Resources) error {
	conn := c.link.conn
	cmd, id, data, err := receiveRelay(conn, c.id, c.layers)
	httpPort := string(data) == ":80\x00" && local.Document != nil
	native := string(data) == blockPort && id == 1 && local.Native != nil
	if err != nil || cmd != 1 || id == 0 || !httpPort && !native {
		return ErrLink
	}
	err = sendRelay(conn, c.id, c.layers, id, 4, nil)
	if err != nil {
		return ErrLink
	}
	if native {
		return c.serveIPFS(ctx, local)
	}
	var request []byte
	for range 20 {
		cmd, stream, part, err := receiveRelay(conn, c.id, c.layers)
		if err != nil || cmd != 2 || stream != id || len(part) == 0 || len(request)+len(part) > maxHeader {
			return ErrLink
		}
		request = append(request, part...)
		if !bytes.Contains(request, []byte("\r\n\r\n")) {
			continue
		}
		result := response(ctx, request, local.Document)
		err = c.writeData(id, result)
		if err != nil {
			return err
		}
		return sendRelay(conn, c.id, c.layers, id, 3, []byte{6})
	}
	return ErrLink
}

func (c *Circuit) writeData(id uint16, data []byte) error {
	for len(data) > 0 {
		size := min(498, len(data))
		err := sendRelay(c.link.conn, c.id, c.layers, id, 2, data[:size])
		if err != nil {
			return ErrLink
		}
		data = data[size:]
	}
	return nil
}

// PeerFeed consumes one authenticated service circuit for one fixed request.
// Accept only our canonical XML envelope, with no redirects or compression.
func (c *Circuit) PeerFeed(ctx context.Context, expected [32]byte) ([]byte, error) {
	return c.readXML(ctx, expected, "/peers", false, 16<<10)
}

// Profile permits only single base36 and base32 components. The owner
// checks the complete name, signed root and installed stylesheet.
func (c *Circuit) Profile(ctx context.Context, expected [32]byte, name, style string) ([]byte, error) {
	if len(name) < 2 || len(name) > 65 || name[0] != 'k' || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789") != "" {
		return nil, ErrLink
	}
	target := "/ipns/" + name + "/"
	if style != "" {
		if len(style) != 59 || style[0] != 'b' || strings.Trim(style, "abcdefghijklmnopqrstuvwxyz234567") != "" {
			return nil, ErrLink
		}
		target += "feed-" + style + ".xsl"
	}
	return c.readXML(ctx, expected, target, style != "", maxReply)
}

func (c *Circuit) readXML(ctx context.Context, expected [32]byte, target string, style bool, limit int) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.role != 37 || len(c.layers) != 4 || expected == [32]byte{} || c.onion != expected {
		return nil, ErrLink
	}
	c.role = 0
	var body []byte
	err := c.once(ctx, func() error {
		conn := c.link.conn
		err := sendRelay(conn, c.id, c.layers, 1, 1, []byte(":80\x00"))
		if err != nil {
			return ErrLink
		}
		cmd, id, data, err := receiveRelay(conn, c.id, c.layers)
		if err != nil || cmd != 4 || id != 1 || len(data) != 0 {
			return ErrLink
		}
		err = c.writeData(1, []byte("GET "+target+" HTTP/1.0\r\n\r\n"))
		if err != nil {
			return err
		}
		raw, err := c.readReply()
		if err != nil {
			return err
		}
		_, payload, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
		if !ok || len(payload) == 0 || len(payload) > limit || !bytes.HasPrefix(raw, []byte(xmlHeader(len(payload), style))) {
			return ErrLink
		}
		body = payload
		return nil
	})
	if err != nil {
		return nil, err
	}
	return body, nil
}
