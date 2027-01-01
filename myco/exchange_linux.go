// Exchange one immutable publication block in a length-prefixed Bitswap message.
// No arbitrary file reads, network discovery or upstream fetch on cache miss.
package myco

import (
	"bytes"
	"context"
	"encoding/binary"
)

const MaxBlockFrame = 20 << 10

func framed(message []byte) []byte {
	return append(binary.AppendUvarint(nil, uint64(len(message))), message...)
}

// BlockRequest asks for one CID at priority 1 using the default Block type.
func BlockRequest(cid string) ([]byte, error) {
	raw, err := parseID(cid)
	if err != nil {
		return nil, err
	}
	entry := append(protoBytes(nil, 10, raw), 16, 1)
	return framed(protoBytes(nil, 10, protoBytes(nil, 10, entry))), nil
}

// BlockReply limits the request to the host-selected approved publication.
// Attachments and other local blocks are outside the grant.
func (n *Node) BlockReply(ctx context.Context, name string, request []byte) ([]byte, error) {
	if len(request) != 45 {
		return nil, ErrPrivate
	}
	raw := request[7:43]
	cid := "b" + cidEncoding.EncodeToString(raw)
	expected, err := BlockRequest(cid)
	if err != nil || !bytes.Equal(request, expected) {
		return nil, ErrPrivate
	}
	p, err := n.SharedPublication(ctx, name)
	if err != nil {
		return nil, err
	}
	var data []byte
	switch cid {
	case p.FeedCID:
		data = p.RSS
	case p.StyleCID:
		data = []byte(stylesheet)
	case p.Root:
		data = directoryBlock(p.FeedCID, len(p.RSS))
	default:
		return nil, ErrPrivate
	}
	if len(data) > MaxBlockFrame {
		return nil, ErrTooLarge
	}
	payload := protoBytes(nil, 10, raw[:4])
	payload = protoBytes(payload, 18, data)
	reply := framed(protoBytes(nil, 26, payload))
	if len(reply) > MaxBlockFrame {
		return nil, ErrTooLarge
	}
	return reply, nil
}

// ImportBlockReply requires the original expected CID. No partial writes.
func (n *Node) ImportBlockReply(ctx context.Context, cid string, reply []byte) error {
	data, err := blockPayload(cid, reply)
	if err != nil {
		return err
	}
	return n.ImportBlock(ctx, cid, data)
}

func blockPayload(cid string, reply []byte) ([]byte, error) {
	if len(reply) > MaxBlockFrame {
		return nil, ErrTooLarge
	}
	raw, err := parseID(cid)
	if err != nil {
		return nil, err
	}
	payload, tail := protoTake(unframe(reply), 26)
	if len(tail) != 0 {
		return nil, ErrBlock
	}
	prefix, rest := protoTake(payload, 10)
	if !bytes.Equal(prefix, raw[:4]) {
		return nil, ErrBlock
	}
	data, tail := protoTake(rest, 18)
	if data == nil || len(tail) != 0 {
		return nil, ErrBlock
	}
	return data, nil
}
