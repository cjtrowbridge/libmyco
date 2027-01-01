// A third node signs and advertises the content, then goes offline.
// The router may return only its own cache. The reader never fetches a block.
package myco

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

func (b *blockTrial) seedRouting(t *testing.T, router *Node) {
	t.Helper()
	ctx := t.Context()
	owner := testNode(t, t.TempDir())
	device, onion := randomKey(), randomKey()
	peer, err := owner.CreateIPFSIdentity(ctx, device)
	requireOK(t, err)
	address, err := owner.CreateOnionIdentity(ctx, onion)
	requireOK(t, err)
	id, err := owner.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	b.feed, err = owner.Publish(ctx, id, sampleFeed(), time.Now().Add(time.Hour))
	requireOK(t, err)
	requireOK(t, owner.AllowSharing(ctx, id, b.feed.Name, b.feed.Sequence))
	ad, err := owner.Advertise(ctx, b.feed.Name, device, onion)
	requireOK(t, err)
	requireOK(t, router.RememberProvider(ctx, b.feed.Name, peer, ad))
	b.provider = Provider{peer, address}
	requireOK(t, owner.Close())
}

func (b blockTrial) routes(t *testing.T, ctx context.Context, reader *Node, docs map[[32]byte][]byte, open torlink.GuardStream, rearmed <-chan struct{}) {
	t.Helper()
	l, err := reader.DirectoryLookup(ctx, b.feed.Name, []Introduction{b.source})
	requireOK(t, err)
	first, err := l.Next(ctx, Provider{}, nil)
	requireOK(t, err)
	if first.Peer != (Provider{b.source.Identity, b.source.Onion}) {
		t.Fatal("wrong seed")
	}
	var contact torlink.Contact
	start := time.Now()
	next, err := l.visit(ctx, b.readerKey, b.source, &contact, docs, open)
	requireOK(t, err)
	req, err := ProviderRequest(b.feed.Root)
	requireOK(t, err)
	if next.Peer != first.Peer || !bytes.Equal(next.Request, req) {
		t.Fatal("wrong second query")
	}
	select {
	case <-rearmed:
	case <-ctx.Done():
		t.Fatal("missing replenishment")
	}
	if time.Since(start) != 15*time.Second {
		t.Fatal("unexpected replenishment time", time.Since(start))
	}
	result, err := l.visit(ctx, b.readerKey, b.source, &contact, docs, open)
	requireOK(t, err)
	if result.Record.Root != b.feed.Root || !bytes.Equal(result.Signed, b.feed.Signed) || len(result.Providers) != 1 || result.Providers[0] != b.provider || result.Request != nil {
		t.Fatal("lookup changed")
	}
	_, err = reader.Block(ctx, b.feed.FeedCID)
	if err == nil || len(reader.providers) != 0 || len(reader.routes) != 0 {
		t.Fatal("implicit fetch or advertisement")
	}
}

func TestNET002RoutingApproval(t *testing.T) {
	ctx := t.Context()
	n, lab, _ := renewalNode(t)
	key := randomKey()
	_, err := n.CreateIPFSIdentity(ctx, key)
	requireOK(t, err)
	source := intro(8)
	source.Onion, err = testNode(t, t.TempDir()).CreateOnionIdentity(ctx, randomKey())
	requireOK(t, err)
	calls := 0
	refused := func(context.Context, int) (net.Conn, error) {
		calls++
		return nil, torlink.ErrLink
	}
	if n.runRouting(ctx, nil, nil, refused, key, "") != ErrIntroduction {
		t.Fatal("unapproved reader")
	}
	l, err := n.DirectoryLookup(ctx, vectorName, []Introduction{source})
	requireOK(t, err)
	visit := func(p Introduction) error {
		_, err := l.visit(ctx, key, p, new(torlink.Contact), lab.Docs, refused)
		return err
	}
	if visit(source) != ErrRouting {
		t.Fatal("unsolicited query")
	}
	_, err = l.Next(ctx, Provider{}, nil)
	requireOK(t, err)
	l.mu.Lock()
	busy := visit(source)
	l.mu.Unlock()
	if busy != ErrRouting || visit(intro(9)) != ErrRouting {
		t.Fatal("busy or switched")
	}
	l.peers[0].expires = time.Now().Unix() - 1
	if visit(source) != ErrExpired || calls != 0 {
		t.Fatal("expired contact")
	}
	l.peers[0].expires = source.Expires
	if visit(source) != torlink.ErrLink || visit(source) != ErrRouting || calls != 1 {
		t.Fatal("outage retry", calls)
	}
}

func TestNET003RoutingEpoch(t *testing.T) {
	ctx := t.Context()
	n, lab, _ := renewalNode(t)
	key := randomKey()
	_, err := n.CreateIPFSIdentity(ctx, key)
	requireOK(t, err)
	seed := intro(9)
	seed.Onion, err = testNode(t, t.TempDir()).CreateOnionIdentity(ctx, randomKey())
	requireOK(t, err)
	l, err := n.DirectoryLookup(ctx, vectorName, []Introduction{seed})
	requireOK(t, err)
	_, err = l.Next(ctx, Provider{}, nil)
	requireOK(t, err)
	replacement := torlab.New(t)
	sample, err := replacement.Snapshot.InitialGuards(time.Now())
	requireOK(t, err)
	n.mu.Lock()
	n.acceptEpoch(replacement.Snapshot, sample)
	n.mu.Unlock()
	_, err = l.visit(ctx, key, seed, new(torlink.Contact), lab.Docs, func(context.Context, int) (net.Conn, error) {
		t.Fatal("stale query reached guard source")
		return nil, torlink.ErrLink
	})
	if err != torlink.ErrLink {
		t.Fatal(err)
	}
}
