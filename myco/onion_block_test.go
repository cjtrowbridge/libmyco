// Run a complete block exchange through two separately initialized nodes.
// A failed pin or withdrawn publication must leave no imported block.
package myco

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
)

type blockTrial struct {
	provider           Provider
	hostKey, readerKey []byte
	readerID           string
	source             Introduction
	owner              AccountID
	feed               Publication
}

func prepareBlocks(t *testing.T, host, reader *Node, address string) blockTrial {
	t.Helper()
	ctx := t.Context()
	hostKey, readerKey := randomKey(), randomKey()
	hostID, err := host.CreateIPFSIdentity(ctx, hostKey)
	requireOK(t, err)
	readerID, err := reader.CreateIPFSIdentity(ctx, readerKey)
	requireOK(t, err)
	id, err := host.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	feed, err := host.Publish(ctx, id, Feed{Title: "Published", Description: strings.Repeat("a", 7000)}, time.Now().Add(time.Hour))
	requireOK(t, err)
	requireOK(t, host.AllowSharing(ctx, id, feed.Name, feed.Sequence))
	source := Introduction{"ipfs", address, providerPort, hostID, time.Now().Unix() + 600}
	return blockTrial{Provider{}, hostKey, readerKey, readerID, source, id, feed}
}

func TestSTO002PublishedBlock(t *testing.T) {
	for _, mode := range []string{"block", "withdraw", "wrong-device", "wrong-reader", "router-block"} {
		t.Run(mode, func(t *testing.T) {
			publishedPair(t, mode)
		})
	}
}

func (b blockTrial) check(t *testing.T, ctx context.Context, mode string, host, reader *Node, docs map[[32]byte][]byte, open torlink.GuardStream) {
	t.Helper()
	switch mode {
	case "withdraw":
		requireOK(t, host.StopSharing(ctx, b.owner, b.feed.Name))
	case "wrong-device":
		b.source.Identity = AccountID{8}.Name()
	}
	cid := b.feed.FeedCID
	err := reader.fetchBlock(ctx, b.readerKey, b.source, cid, new(torlink.Contact), docs, open)
	data, readErr := reader.Block(ctx, cid)
	if mode == "block" {
		requireOK(t, err)
		requireOK(t, readErr)
		if !bytes.Equal(data, b.feed.RSS) {
			t.Fatal("changed content")
		}
		return
	}
	if err != torlink.ErrLink || !errors.Is(readErr, os.ErrNotExist) || data != nil {
		t.Fatal("unauthorized transfer", err, readErr)
	}
}

func TestNET002BlockApproval(t *testing.T) {
	ctx := t.Context()
	host, reader := testNode(t, t.TempDir()), testNode(t, t.TempDir())
	b := prepareBlocks(t, host, reader, onionAddress([32]byte{9}))
	never := func(context.Context, int) (net.Conn, error) {
		t.Fatal("unapproved connection")
		return nil, torlink.ErrLink
	}
	fetch := func(source Introduction, cid string, key []byte) error {
		return reader.fetchBlock(ctx, key, source, cid, new(torlink.Contact), nil, never)
	}
	cid := b.feed.FeedCID
	bad := b.source
	bad.Port++
	if fetch(bad, cid, b.readerKey) != ErrIntroduction || fetch(b.source, "bad", b.readerKey) == nil {
		t.Fatal("invalid destination or CID")
	}
	bad = b.source
	bad.Expires = time.Now().Unix() - 1
	if fetch(bad, cid, b.readerKey) != ErrIntroduction || fetch(b.source, cid, randomKey()) != ErrCredentials {
		t.Fatal("expiry or device")
	}
	bad = b.source
	bad.Identity = b.readerID
	if fetch(bad, cid, b.readerKey) != ErrIntroduction || fetch(b.source, cid, b.readerKey) != torlink.ErrLink {
		t.Fatal("self or unavailable")
	}
	if host.runBlocks(ctx, nil, nil, never, b.hostKey, "", b.feed.Name) != ErrIntroduction {
		t.Fatal("missing reader")
	}
	requireOK(t, host.StopSharing(ctx, b.owner, b.feed.Name))
	if host.runBlocks(ctx, nil, nil, never, b.hostKey, b.readerID, b.feed.Name) == nil {
		t.Fatal("missing grant")
	}
	requireOK(t, reader.SetSuspended(ctx, true))
	if fetch(b.source, cid, b.readerKey) != ErrSuspended {
		t.Fatal("suspended")
	}
}
