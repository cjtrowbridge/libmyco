// Compare remote documents to a trusted signed publication and fixed style.
// Verify refusal before circuit setup and after withdrawal of a live grant.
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

func TestWEB004ProfileInputs(t *testing.T) {
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	id, err := n.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	p, err := n.Publish(ctx, id, sampleFeed(), time.Now().Add(time.Hour))
	requireOK(t, err)
	address, err := n.CreateOnionIdentity(ctx, randomKey())
	requireOK(t, err)
	read := func(host string, signed []byte) error {
		doc, err := n.readProfile(ctx, host, p.Name, signed, false, new(torlink.Contact), nil, func(context.Context, int) (net.Conn, error) {
			t.Fatal("unexpected guard")
			return nil, torlink.ErrLink
		})
		if doc.Body != nil {
			t.Fatal("partial profile")
		}
		return err
	}
	raw := p.Record
	raw.Root = p.FeedCID
	if read("bad", p.Signed) != ErrIntroduction || read(address, nil) != ErrRecord || read(address, raw.sign(n.active[id].key)) != ErrRecord || read(address, p.Signed) != torlink.ErrLink {
		t.Fatal("bad trust input")
	}
	requireOK(t, n.SetSuspended(ctx, true))
	if read(address, p.Signed) != ErrSuspended {
		t.Fatal("suspended")
	}
	for _, style := range []bool{false, true} {
		doc, err := verifiedProfile([]byte("<html/>"), p.Record, style)
		if err != ErrBlock || doc.Body != nil {
			t.Fatal("unapproved content")
		}
	}
	bad := []byte("<rss/>")
	raw.Root = blockID(directoryCodec, directoryBlock(blockID(rawCodec, bad), len(bad)))
	doc, err := verifiedProfile(bad, raw, false)
	if err == nil || doc.Body != nil {
		t.Fatal("noncanonical feed")
	}
}

func TestWEB004WithdrawnProfile(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	lab := torlab.New(t)
	host, viewer := handoffStore(t, lab), handoffStore(t, lab)
	id, err := host.n.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	p, err := host.n.Publish(ctx, id, sampleFeed(), time.Now().Add(time.Hour))
	requireOK(t, err)
	requireOK(t, host.n.AllowSharing(ctx, id, p.Name, p.Sequence))
	run := func(open torlink.GuardStream) error {
		return host.n.runService(ctx, host.unlock, host.docs, open)
	}
	use := func(open torlink.GuardStream, _ <-chan struct{}) {
		requireOK(t, host.n.StopSharing(ctx, id, p.Name))
		doc, err := viewer.n.readProfile(ctx, host.contact.Onion, p.Name, p.Signed, false, new(torlink.Contact), viewer.docs, open)
		if err != torlink.ErrLink || doc.Body != nil {
			t.Fatal("withdrawn document")
		}
	}
	serviceTrial(t, ctx, lab, host.n, host.contact.Onion, 1, run, use)
}

type handoffNode struct {
	n                 *Node
	id                AccountID
	docs              map[[32]byte][]byte
	device, onion     []byte
	contact           Introduction
	root              string
	credential, guard []byte
}

func handoffStore(t *testing.T, lab *torlab.Lab) handoffNode {
	t.Helper()
	ctx := t.Context()
	root := t.TempDir()
	credential, guard := randomKey(), randomKey()
	n := testNode(t, root)
	docs := installTrialDirectory(t, ctx, lab, n, guard, true)
	id, err := n.GenerateCredentials(ctx, credential)
	requireOK(t, err)
	device, onion := randomKey(), randomKey()
	peer, err := n.CreateIPFSIdentity(ctx, device)
	requireOK(t, err)
	address, err := n.CreateOnionIdentity(ctx, onion)
	requireOK(t, err)
	contact := Introduction{"ipfs", address, providerPort, peer, time.Now().Unix() + 600}
	return handoffNode{n, id, docs, device, onion, contact, root, credential, guard}
}

func (h handoffNode) unlock(context.Context) ([]byte, error) {
	return bytes.Clone(h.onion), nil
}
