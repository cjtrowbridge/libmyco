// Send exactly one provider claim followed by its signed value.
// Admission is a separate service role. A lost echo is uncertain delivery.
package channel

import (
	"bytes"
	"context"
	"io"

	"github.com/cjtrowbridge/libmyco/myco/internal/ipfs"
)

func (local Resources) valid() bool {
	if local.Register != nil {
		return local.Native == nil && local.Document == nil && !local.Routing
	}
	return local.Native != nil || local.Document != nil
}

// A single supported onion3 peer entry and a SHA-256 multihash.
func providerFrame(data []byte) bool {
	return len(data) == 122 && bytes.HasPrefix(data, []byte{121, 8, 2, 18, 34, 18, 32})
}

func (local Resources) acceptListing(ctx context.Context, conn io.ReadWriter) error {
	claim, err := readFrame(conn)
	if err != nil || !providerFrame(claim) {
		return ErrLink
	}
	value, err := readFrame(conn)
	if err != nil || local.Register(ctx, claim, value) != nil {
		return ErrLink
	}
	n, err := conn.Write(value)
	if err != nil || n != len(value) {
		return ErrLink
	}
	return nil
}

// Announce consumes one pinned circuit. Recheck the local grant after
// authenticating the cache and before releasing either message.
func (c *Circuit) Announce(ctx context.Context, sub [32]byte, peer BlockPeer, claim, value []byte, current func() bool) error {
	if !providerFrame(claim) || len(value) == 0 || len(value) > maxReply || current == nil {
		return ErrLink
	}
	r, err := plan(LocalPeer{Key: peer.Expected, Onion: sub, Pinned: true}, blockPort)
	if err != nil {
		return err
	}
	return r.client(ctx, c, blockPort, peer.Expected, func(stream *shortStream) error {
		conn, err := ipfs.Negotiate(ctx, stream, peer.Host, peer.Expected, false, ipfs.Kademlia)
		if err != nil || !current() {
			return ErrLink
		}
		pair := append(bytes.Clone(claim), value...)
		n, err := conn.Write(pair)
		if err != nil || n != len(pair) {
			return ErrLink
		}
		echo, err := readFrame(conn)
		if err != nil || !bytes.Equal(echo, value) {
			return ErrLink
		}
		return nil
	})
}
