// Compare fixed Bitswap message bytes and check exact permission scope.
// Truncation, substitution and malformed lengths must not install an object.
package myco

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSTO002Frames(t *testing.T) {
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	request, err := BlockRequest(helloCID)
	requireOK(t, err)
	if hex.EncodeToString(request) != "2c0a2a0a280a2401551220b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde91001" {
		t.Fatal("request bytes")
	}
	reply, err := hex.DecodeString("151a130a0401551220120b68656c6c6f20776f726c64")
	requireOK(t, err)
	for i := range reply {
		if n.ImportBlockReply(ctx, helloCID, reply[:i]) != ErrBlock {
			t.Fatal("short frame")
		}
		changed := bytes.Clone(reply)
		changed[i] ^= 1
		if n.ImportBlockReply(ctx, helloCID, changed) != ErrBlock {
			t.Fatal("corrupt frame", i)
		}
	}
	_, err = n.Block(ctx, helloCID)
	if !os.IsNotExist(err) {
		t.Fatal("partial block")
	}
	for _, bad := range [][]byte{framed(append(bytes.Clone(reply[1:]), 0)), framed(protoBytes(nil, 26, append(bytes.Clone(reply[3:]), 0))), framed(protoBytes(nil, 26, reply[3:9]))} {
		if n.ImportBlockReply(ctx, helloCID, bad) != ErrBlock {
			t.Fatal("bad protobuf")
		}
	}
	if n.ImportBlockReply(ctx, "", reply) != ErrBlock || n.ImportBlockReply(ctx, helloCID, make([]byte, MaxBlockFrame+1)) != ErrTooLarge {
		t.Fatal("bounds")
	}
	requireOK(t, n.ImportBlockReply(ctx, helloCID, reply))
	requireOK(t, n.ImportBlockReply(ctx, helloCID, reply))
}

func TestSEC002BlockGrants(t *testing.T) {
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	other := testNode(t, t.TempDir())
	id, err := n.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	p, err := n.Publish(ctx, id, sampleFeed(), time.Now().Add(time.Hour))
	requireOK(t, err)
	req, err := BlockRequest(p.FeedCID)
	requireOK(t, err)
	deny := func(request []byte, want error) {
		t.Helper()
		data, err := n.BlockReply(ctx, p.Name, request)
		if err != want || data != nil {
			t.Fatal("unexpected response", err)
		}
	}
	deny(req, ErrPrivate)
	requireOK(t, n.AllowSharing(ctx, id, p.Name, p.Sequence))
	deny(nil, ErrPrivate)
	for i := range req {
		bad := bytes.Clone(req)
		bad[i] ^= 1
		deny(bad, ErrPrivate)
	}
	for _, cid := range []string{p.Root, p.FeedCID, p.StyleCID} {
		request, err := BlockRequest(cid)
		requireOK(t, err)
		data, err := n.BlockReply(ctx, p.Name, request)
		requireOK(t, err)
		requireOK(t, other.ImportBlockReply(ctx, cid, data))
	}
	private, err := n.PutBlock(ctx, []byte("unlisted"))
	requireOK(t, err)
	ask, err := BlockRequest(private)
	requireOK(t, err)
	deny(ask, ErrPrivate)
	for _, size := range []int{MaxBlockFrame, MaxBlockFrame + 1} {
		f := Feed{Title: "limit", Description: "x"}
		raw, err := renderFeed(f, p.Name, 2, time.Now())
		requireOK(t, err)
		f.Description = strings.Repeat("a", size+1-len(raw))
		q, err := n.Publish(ctx, id, f, time.Now().Add(time.Hour))
		requireOK(t, err)
		requireOK(t, n.AllowSharing(ctx, id, p.Name, q.Sequence))
		ask, err = BlockRequest(q.FeedCID)
		requireOK(t, err)
		deny(ask, ErrTooLarge)
		deny(req, ErrPrivate)
	}
}
