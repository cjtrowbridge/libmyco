// Read a selected public profile on an isolated authenticated onion.
// Validate the signed root independently. Never retain or execute remote XML.
package myco

import (
	"bytes"
	"context"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
)

func (n *Node) readProfile(ctx context.Context, address, name string, signed []byte, style bool, contact *torlink.Contact, docs map[[32]byte][]byte, open torlink.GuardStream) (Document, error) {
	key, ok := onionKey(address)
	if !ok {
		return Document{}, ErrIntroduction
	}
	record, err := VerifyRecord(name, signed, time.Now())
	if err != nil {
		return Document{}, err
	}
	_, err = rootKey(record.Root)
	if err != nil || record.Sequence == 0 {
		return Document{}, ErrRecord
	}
	n.mu.Lock()
	epoch := n.directory
	err = n.serving(ctx)
	n.mu.Unlock()
	if err != nil {
		return Document{}, err
	}
	ctx, cancel := context.WithDeadline(ctx, record.Expires)
	defer cancel()
	c, sub, err := n.transport.Connect(ctx, epoch, docs, key, contact, open)
	if err != nil {
		return Document{}, err
	}
	defer c.Close()
	leaf := ""
	if style {
		leaf = styleCID
	}
	body, err := c.Profile(ctx, sub, name, leaf)
	if err != nil {
		return Document{}, err
	}
	return verifiedProfile(body, record, style)
}

func verifiedProfile(body []byte, record Record, style bool) (Document, error) {
	if style {
		if !bytes.Equal(body, []byte(stylesheet)) {
			return Document{}, ErrBlock
		}
		return Document{MediaType: "text/xsl; charset=utf-8", Body: body}, nil
	}
	root := directoryBlock(blockID(rawCodec, body), len(body))
	if blockID(directoryCodec, root) != record.Root {
		return Document{}, ErrBlock
	}
	_, err := readFeed(body, record)
	if err != nil {
		return Document{}, err
	}
	return Document{MediaType: "application/xml; charset=utf-8", Body: body}, nil
}
