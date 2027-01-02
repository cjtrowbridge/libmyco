// Transfer one small v3 service descriptor on a dedicated HSDir circuit.
// BEGIN_DIR addresses only the terminal relay's own directory.
package channel

import (
	"bytes"
	"context"
	"encoding/base64"
	"strconv"
	"strings"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

// Upload checks the signed object before sending it to a selected directory.
func (c *Circuit) Upload(ctx context.Context, target Target, doc []byte, intro directory.Hop) error {
	if len(doc) > maxReply {
		return ErrLink
	}
	_, _, err := target.period.ReadDescriptor(doc, nil, intro, time.Now())
	if err != nil {
		return err
	}
	_, err = c.transfer(ctx, target, doc)
	return err
}

// Fetch returns only an authenticated introduction from the expected period.
func (c *Circuit) Fetch(ctx context.Context, target Target, previous *uint64, s directory.Snapshot, docs map[[32]byte][]byte) (Introduction, error) {
	if target.digest != s.Digest {
		return Introduction{}, ErrLink
	}
	data, err := c.transfer(ctx, target, nil)
	if err != nil {
		return Introduction{}, err
	}
	return target.period.resolve(data, previous, s, docs, time.Now())
}

func (c *Circuit) transfer(ctx context.Context, target Target, doc []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.role != 0 || len(c.layers) != 3 || !target.allows(c.endpoint, doc != nil, time.Now()) {
		return nil, ErrLink
	}
	c.role = 13
	var body []byte
	err := c.once(ctx, func() error {
		req := "GET /tor/hs/3/" + base64.RawStdEncoding.EncodeToString(target.period.Blinded[:]) + " HTTP/1.0\r\n\r\n"
		if doc != nil {
			req = "POST /tor/hs/3/publish HTTP/1.0\r\nContent-Length: " + strconv.Itoa(len(doc)) + "\r\n\r\n"
		}
		err := c.beginDirectory(append([]byte(req), doc...))
		if err != nil {
			return err
		}
		data, err := c.receiveBody(descriptorLimit, 120)
		if err != nil {
			return err
		}
		body, err = boundedResponse(data, descriptorLimit)
		return err
	})
	if err != nil {
		return nil, err
	}
	if !target.allows(c.endpoint, doc != nil, time.Now()) {
		return nil, ErrLink
	}
	return body, nil
}

func (c *Circuit) directoryStream(request []byte) ([]byte, error) {
	err := c.beginDirectory(request)
	if err != nil {
		return nil, err
	}
	return c.readReply()
}

func (c *Circuit) beginDirectory(request []byte) error {
	conn := c.link.conn
	err := sendRelay(conn, c.id, c.layers, 1, 13, nil)
	if err != nil {
		return ErrLink
	}
	cmd, id, _, err := receiveRelay(conn, c.id, c.layers)
	if err != nil || cmd != 4 || id != 1 {
		return ErrLink
	}
	return c.writeData(id, request)
}

func (c *Circuit) readReply() ([]byte, error) {
	return c.receiveBody(maxReply, 50)
}

func (c *Circuit) receiveBody(limit, cells int) ([]byte, error) {
	conn := c.link.conn
	var response []byte
	for count := 1; count <= cells; count++ {
		cmd, id, data, err := receiveRelay(conn, c.id, c.layers)
		if err != nil || id != 1 {
			return nil, ErrLink
		}
		if cmd == 3 && len(data) == 1 && data[0] == 6 {
			return response, nil
		}
		if cmd != 2 || len(data) == 0 || len(response)+len(data) > limit+2048 {
			return nil, ErrLink
		}
		response = append(response, data...)
		if cells > 50 && count%50 == 0 {
			err = c.acknowledge(count)
			if err != nil {
				return nil, ErrLink
			}
		}
	}
	return nil, ErrLink
}

func directoryResponse(data []byte) ([]byte, error) {
	return boundedResponse(data, maxReply)
}

func boundedResponse(data []byte, limit int) ([]byte, error) {
	end := bytes.Index(data, []byte("\r\n\r\n"))
	if end < 0 || end > 2044 {
		return nil, ErrLink
	}
	body := data[end+4:]
	if len(body) > limit {
		return nil, ErrLink
	}
	status, headers, _ := strings.Cut(string(data[:end]), "\r\n")
	if !strings.HasPrefix(status, "HTTP/1.0 200 ") && !strings.HasPrefix(status, "HTTP/1.1 200 ") {
		return nil, ErrLink
	}
	var length, identity bool
	for line := range strings.SplitSeq(headers, "\r\n") {
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok || key == "" || strings.ContainsAny(key, " \t\n\r") || strings.ContainsAny(value, "\r\n") {
			return nil, ErrLink
		}
		switch strings.ToLower(key) {
		case "content-length":
			if length || strings.TrimSpace(value) != strconv.Itoa(len(body)) {
				return nil, ErrLink
			}
			length = true
		case "content-encoding":
			if identity || !strings.EqualFold(strings.TrimSpace(value), "identity") {
				return nil, ErrLink
			}
			identity = true
		case "transfer-encoding":
			return nil, ErrLink
		}
	}
	return body, nil
}
