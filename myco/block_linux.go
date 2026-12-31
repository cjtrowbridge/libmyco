// Store immutable IPFS blocks in the locked local directory.
// Validate a canonical CID before forming a path and rehash on every read.
package myco

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"io"
	"os"
)

// MaxBlockSize is the local per-block limit. Larger objects need chunking.
const MaxBlockSize = 1 << 20

var (
	ErrBlock    = errors.New("myco: invalid block or content identifier")
	ErrTooLarge = errors.New("myco: object exceeds size limit")
)

const rawCodec byte = 0x55
const directoryCodec byte = 0x70
const blockPrefix = "myco-block-"

var cidEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// The supported CIDv1 fields all have single-byte unsigned varints.
func blockID(codec byte, data []byte) string {
	sum := sha256.Sum256(data)
	raw := append([]byte{1, codec, 0x12, sha256.Size}, sum[:]...)
	return "b" + cidEncoding.EncodeToString(raw)
}

func parseID(id string) ([]byte, error) {
	if len(id) != 59 || id[0] != 'b' {
		return nil, ErrBlock
	}
	raw, err := cidEncoding.DecodeString(id[1:])
	if err != nil || len(raw) != 36 || raw[0] != 1 || (raw[1] != rawCodec && raw[1] != directoryCodec) || raw[2] != 0x12 || raw[3] != 32 || cidEncoding.EncodeToString(raw) != id[1:] {
		return nil, ErrBlock
	}
	return raw, nil
}

// PutBlock stores up to MaxBlockSize bytes and returns their raw CIDv1.
// Local storage never grants permission to advertise or serve the block.
func (n *Node) PutBlock(ctx context.Context, data []byte) (string, error) {
	if len(data) > MaxBlockSize {
		return "", ErrTooLarge
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return "", err
	}
	return n.put(ctx, rawCodec, data)
}

func (n *Node) put(ctx context.Context, codec byte, data []byte) (string, error) {
	id := blockID(codec, data)
	err := n.storeBlock(ctx, id, data)
	if err != nil {
		return "", err
	}
	return id, nil
}

// ImportBlock verifies bytes against a separately supplied CID before commit.
// Repeating a successful import verifies the existing copy.
func (n *Node) ImportBlock(ctx context.Context, id string, data []byte) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return err
	}
	if len(data) > MaxBlockSize {
		return ErrTooLarge
	}
	raw, err := parseID(id)
	if err != nil || blockID(raw[1], data) != id {
		return ErrBlock
	}
	return n.storeBlock(ctx, id, data)
}

// Only callers that computed or verified id may use storeBlock.
func (n *Node) storeBlock(ctx context.Context, id string, data []byte) error {
	_, err := n.block(id)
	if errors.Is(err, os.ErrNotExist) {
		return n.save(ctx, blockPrefix+id, data)
	}
	return err
}

// Block returns a fresh verified local copy or os.ErrNotExist for a missing CID.
func (n *Node) Block(ctx context.Context, id string) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return nil, err
	}
	return n.block(id)
}

func (n *Node) block(id string) ([]byte, error) {
	raw, err := parseID(id)
	if err != nil {
		return nil, err
	}
	f, err := n.openLocal(blockPrefix + id)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > MaxBlockSize {
		return nil, ErrBlock
	}
	data := make([]byte, info.Size()+1)
	count, err := io.ReadFull(f, data)
	if (err != io.ErrUnexpectedEOF && err != io.EOF) || int64(count) != info.Size() || blockID(raw[1], data[:count]) != id {
		return nil, ErrBlock
	}
	return data[:count:count], nil
}
