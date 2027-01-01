//go:build go1.25

// Follow one signed revision through three separate scheduled providers.
// Each new reader starts without a copy or an address for its provider.
package myco

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

func (r handoffNode) discover(t *testing.T, ctx context.Context, lab *torlab.Lab, router handoffNode, name string) LookupStep {
	t.Helper()
	var result LookupStep
	run := func(open torlink.GuardStream) error {
		return router.n.runRouting(ctx, router.unlock, router.docs, open, router.device, r.contact.Identity)
	}
	use := func(open torlink.GuardStream, ready <-chan struct{}) {
		l, err := r.n.DirectoryLookup(ctx, name, []Introduction{router.contact})
		requireOK(t, err)
		first, err := l.Next(ctx, Provider{}, nil)
		requireOK(t, err)
		var contact torlink.Contact
		second, err := l.visit(ctx, r.device, router.contact, &contact, r.docs, open)
		requireOK(t, err)
		if second.Peer != first.Peer || second.Request == nil {
			t.Fatal("missing provider query")
		}
		select {
		case <-ready:
		case <-ctx.Done():
			t.Fatal("no replenishment")
		}
		result, err = l.visit(ctx, r.device, router.contact, &contact, r.docs, open)
		requireOK(t, err)
		if result.Request != nil || len(result.Providers) != 1 {
			t.Fatal("unexpected provider list")
		}
	}
	serviceTrial(t, ctx, lab, router.n, router.contact.Onion, 2, run, use)
	return result
}

func (r handoffNode) receive(t *testing.T, ctx context.Context, lab *torlab.Lab, source handoffNode, name string, result LookupStep) Publication {
	t.Helper()
	// The test operator approves the returned device after independent comparison.
	p := result.Providers[0]
	if p.PeerID != source.contact.Identity || p.Onion != source.contact.Onion {
		t.Fatal("unapproved provider")
	}
	approved := Introduction{"ipfs", p.Onion, providerPort, p.PeerID, time.Now().Unix() + 120}
	run := func(open torlink.GuardStream) error {
		return source.n.runBlocks(ctx, source.unlock, source.docs, open, source.device, r.contact.Identity, name)
	}
	var got Publication
	use := func(open torlink.GuardStream, _ <-chan struct{}) {
		var err error
		got, err = r.n.syncFollow(ctx, r.id, name, result, approved, r.device, new(torlink.Contact), r.docs, open)
		requireOK(t, err)
	}
	serviceTrial(t, ctx, lab, source.n, p.Onion, 2, run, use)
	return got
}

func TestREP003ScheduledHandoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		lab := torlab.New(t)
		source := handoffStore(t, lab)
		start := time.Now()
		original, err := source.n.Publish(ctx, source.id, sampleFeed(), start.Add(time.Hour))
		requireOK(t, err)
		name := original.Name
		for round := range 3 {
			reader := handoffStore(t, lab)
			router := handoffStore(t, lab)
			requireOK(t, reader.n.Follow(ctx, reader.id, name))
			_, err = reader.n.Block(ctx, original.Root)
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatal("preloaded root")
			}
			_, err = source.n.Advertise(ctx, name, source.device, source.onion)
			if err == nil {
				t.Fatal("implicit advertisement")
			}
			requireOK(t, source.n.AllowSharing(ctx, source.id, name, original.Sequence))
			ad, err := source.n.Advertise(ctx, name, source.device, source.onion)
			requireOK(t, err)
			// Only this cache insertion is local. No route is given to the reader.
			requireOK(t, router.n.RememberProvider(ctx, name, source.contact.Identity, ad))
			result := reader.discover(t, ctx, lab, router, name)
			requireOK(t, router.n.Close())
			got := reader.receive(t, ctx, lab, source, name, result)
			requireOK(t, source.n.Close())
			if !bytes.Equal(got.RSS, original.RSS) || !bytes.Equal(got.Signed, original.Signed) || got.Root != original.Root {
				t.Fatal("different publication", round)
			}
			status, err := reader.n.Retention(ctx, reader.id, name, 0)
			requireOK(t, err)
			if !status.Following || status.Sharing || status.Latest != original.Sequence {
				t.Fatal("unexpected policy", round)
			}
			_, err = reader.n.PublicDocument(ctx, "GET", "/ipns/"+name+"/")
			if err == nil {
				t.Fatal("unapproved reader service")
			}
			source = reader
		}
		if time.Since(start) != 90*time.Second {
			t.Fatal("unexpected maintenance schedule")
		}
		noProvider(t, ctx, lab, source, original)
	})
}

func noProvider(t *testing.T, ctx context.Context, lab *torlab.Lab, holder handoffNode, original Publication) {
	t.Helper()
	fresh := handoffStore(t, lab)
	requireOK(t, fresh.n.Follow(ctx, fresh.id, original.Name))
	result := LookupStep{Record: original.Record, Signed: original.Signed, Providers: []Provider{{holder.contact.Identity, holder.contact.Onion}}}
	attempts := 0
	outage := func(context.Context, int) (net.Conn, error) {
		attempts++
		return nil, torlink.ErrLink
	}
	_, err := fresh.n.syncFollow(ctx, fresh.id, original.Name, result, holder.contact, fresh.device, new(torlink.Contact), fresh.docs, outage)
	if err != torlink.ErrLink || attempts != 1 {
		t.Fatal("outage", err, attempts)
	}
	requireOK(t, holder.n.AllowSharing(ctx, holder.id, original.Name, original.Sequence))
	root := "/ipns/" + original.Name + "/"
	rss, err := holder.n.PublicDocument(ctx, "GET", root)
	requireOK(t, err)
	style, err := holder.n.PublicDocument(ctx, "GET", root+styleName)
	requireOK(t, err)
	if !bytes.Equal(rss.Body, original.RSS) || !bytes.Equal(style.Body, []byte(stylesheet)) {
		t.Fatal("replicated documents changed")
	}
	viewReplica(t, ctx, lab, holder, fresh, original)
	requireOK(t, holder.n.StopSharing(ctx, holder.id, original.Name))
	requireOK(t, holder.n.SetSuspended(ctx, true))
	p, err := holder.n.Resolve(ctx, original.Name)
	requireOK(t, err)
	if !bytes.Equal(p.RSS, original.RSS) || !bytes.Equal(p.Signed, original.Signed) {
		t.Fatal("lost offline publication")
	}
}

func viewReplica(t *testing.T, ctx context.Context, lab *torlab.Lab, host, viewer handoffNode, original Publication) {
	t.Helper()
	run := func(open torlink.GuardStream) error {
		return host.n.runService(ctx, host.unlock, host.docs, open)
	}
	use := func(open torlink.GuardStream, ready <-chan struct{}) {
		var contact torlink.Contact
		read := func(style bool) (Document, error) {
			return viewer.n.readProfile(ctx, host.contact.Onion, original.Name, original.Signed, style, &contact, viewer.docs, open)
		}
		rss, err := read(false)
		requireOK(t, err)
		select {
		case <-ready:
		case <-ctx.Done():
			t.Fatal("missing style circuit")
		}
		style, err := read(true)
		requireOK(t, err)
		if !bytes.Equal(rss.Body, original.RSS) || !bytes.Equal(style.Body, []byte(stylesheet)) || rss.MediaType != "application/xml; charset=utf-8" || style.MediaType != "text/xsl; charset=utf-8" {
			t.Fatal("wrong served document")
		}
		_, err = viewer.n.Block(ctx, original.FeedCID)
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal("implicit retention")
		}
	}
	serviceTrial(t, ctx, lab, host.n, host.contact.Onion, 2, run, use)
}
