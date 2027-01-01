// Verify signed content, XML and routing through isolated onion paths.
// All disposable peers use the same public library as host applications.
package channel_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco"
	"github.com/cjtrowbridge/libmyco/myco/internal/channel"
)

func TestSTO002IsolatedBlock(t *testing.T) {
	ctx := t.Context()
	open := func() *myco.Node {
		n, err := myco.Open(ctx, myco.Config{DataDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			n.Close()
		})
		return n
	}
	source, target := open(), open()
	key := make([]byte, 32)
	rand.Read(key)
	id, err := source.GenerateCredentials(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	p, err := source.Publish(ctx, id, myco.Feed{Title: "Block", Description: strings.Repeat("t", 7000)}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	err = source.AllowSharing(ctx, id, p.Name, p.Sequence)
	if err != nil {
		t.Fatal(err)
	}
	request, err := myco.BlockRequest(p.FeedCID)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"cut", "alter", "block", "withdraw"} {
		kind := "block"
		if mode == "cut" {
			kind = mode
		}
		client, host := channel.MeetingPair(t, kind)
		a, b := channel.Devices(t)
		if mode == "withdraw" {
			err = source.StopSharing(ctx, id, p.Name)
			if err != nil {
				t.Fatal(err)
			}
		}
		done := make(chan error, 1)
		go func() {
			done <- host.ServeBlock(ctx, b, func(ctx context.Context, req []byte) ([]byte, error) {
				raw, err := source.BlockReply(ctx, p.Name, req)
				if mode == "alter" {
					raw[len(raw)-1] ^= 1
				}
				return raw, err
			})
		}()
		reply, err := client.RequestBlock(ctx, a, request)
		serving := <-done
		if mode == "cut" || mode == "withdraw" {
			if err != channel.ErrLink || serving != channel.ErrLink || reply != nil {
				t.Fatal(mode, serving, err)
			}
		} else {
			if err != nil || serving != nil {
				t.Fatal(mode, serving, err)
			}
			err = target.ImportBlockReply(ctx, p.FeedCID, reply)
			if mode == "alter" && err != myco.ErrBlock || mode == "block" && err != nil {
				t.Fatal(mode, err)
			}
		}
		data, err := target.Block(ctx, p.FeedCID)
		if mode == "alter" || mode == "cut" {
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatal("partial import")
			}
		} else if err != nil || !bytes.Equal(data, p.RSS) {
			t.Fatal("lost block")
		}
		_, err = client.RequestBlock(ctx, a, request)
		if err != channel.ErrLink || host.ServeBlock(ctx, b, nil) != channel.ErrLink {
			t.Fatal("reused")
		}
	}
}

func TestWEB002IsolatedStream(t *testing.T) {
	ctx := t.Context()
	n, err := myco.Open(ctx, myco.Config{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	key := make([]byte, 32)
	rand.Read(key)
	id, err := n.GenerateCredentials(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	p, err := n.Publish(ctx, id, myco.Feed{Title: "Test", Description: strings.Repeat("letter", 1000)}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(ctx context.Context, path string) ([]byte, bool) {
		doc, _ := n.PublicDocument(ctx, "GET", path)
		return doc.Body, strings.HasPrefix(doc.MediaType, "text/xsl")
	}
	hints := channel.Get(t, lookup, "/peers")
	_, xml, ok := bytes.Cut(hints, []byte("\r\n\r\n"))
	peers, err := myco.ParseIntroductions(xml)
	if err != nil || !ok || len(peers) != 0 || bytes.Contains(xml, []byte(p.Name)) {
		t.Fatal("private introduction", err)
	}
	base := "/ipns/" + p.Name + "/"
	err = n.AllowSharing(ctx, id, p.Name, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"", p.StyleName} {
		doc, err := n.PublicDocument(ctx, "GET", base+file)
		raw := channel.Get(t, lookup, base+file)
		header, body, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
		if err != nil || !ok || !bytes.Contains(header, []byte(doc.MediaType)) || !bytes.Equal(body, doc.Body) {
			t.Fatal("public XML differs")
		}
	}
	err = n.StopSharing(ctx, id, p.Name)
	if err != nil {
		t.Fatal(err)
	}
	denied := channel.Get(t, lookup, base)
	if !bytes.HasPrefix(denied, []byte("HTTP/1.1 404")) || !bytes.HasSuffix(denied, []byte("Content-Length: 0\r\n\r\n")) {
		t.Fatal("nonempty denial")
	}
}

func routingNode(t *testing.T) *myco.Node {
	n, err := myco.Open(t.Context(), myco.Config{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		n.Close()
	})
	return n
}

func TestDSC002RoutedLookup(t *testing.T) {
	ctx := t.Context()
	source, copy, router := routingNode(t), routingNode(t), routingNode(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	author, err := source.GenerateCredentials(ctx, randBytes())
	check(err)
	pub, err := source.Publish(ctx, author, myco.Feed{Title: "Isolated", Description: "Original"}, time.Now().Add(time.Hour))
	check(err)
	check(source.Close())
	owner, err := copy.GenerateCredentials(ctx, randBytes())
	check(err)
	_, err = copy.ImportPublication(ctx, pub.Name, pub.Signed, pub.RSS)
	check(err)
	check(copy.Pin(ctx, owner, pub.Name, pub.Sequence))
	check(copy.AllowSharing(ctx, owner, pub.Name, pub.Sequence))
	device, onion := randBytes(), randBytes()
	peer, err := copy.CreateIPFSIdentity(ctx, device)
	check(err)
	addr, err := copy.CreateOnionIdentity(ctx, onion)
	check(err)
	ad, err := copy.Advertise(ctx, pub.Name, device, onion)
	check(err)
	check(router.RememberProvider(ctx, pub.Name, peer, ad))
	a, b := channel.Devices(t)
	ask := func(req []byte, mode string) []byte {
		t.Helper()
		client, host := channel.MeetingPair(t, "block")
		route, err := channel.Plan(channel.LocalPeer{Key: a.Expected, Onion: client.TestOnion(), Pinned: true}, channel.BlockPort)
		check(err)
		done := make(chan error, 1)
		go func() {
			done <- host.ServeQuery(ctx, b, func(ctx context.Context, raw []byte) ([]byte, error) {
				reply, err := router.RoutingReply(ctx, raw)
				if mode == "tamper" {
					reply[len(reply)-1] ^= 1
				}
				return reply, err
			})
		}()
		result, err := route.Query(ctx, client, a, req)
		serve := <-done
		if mode == "withdrawn" {
			if err != channel.ErrLink || serve != channel.ErrLink || result != nil {
				t.Fatal("withdrawn answer")
			}
		} else {
			check(serve)
			check(err)
		}
		return result
	}
	value, err := myco.ValueRequest(pub.Name)
	check(err)
	_, _, err = myco.ReadValue(pub.Name, ask(value, "tamper"))
	if err == nil {
		t.Fatal("trusted router over publisher")
	}
	record, signed, err := myco.ReadValue(pub.Name, ask(value, "valid"))
	check(err)
	if !bytes.Equal(pub.Signed, signed) || record.Root != pub.Root {
		t.Fatal("changed signed root")
	}
	query, err := myco.ProviderRequest(record.Root)
	check(err)
	providers, err := myco.ReadProviders(record.Root, ask(query, "valid"))
	check(err)
	if len(providers) != 1 || providers[0].PeerID != peer || providers[0].Onion != addr {
		t.Fatal("wrong route")
	}
	page, err := copy.PublicDocument(ctx, "GET", "/ipns/"+record.Name+"/")
	check(err)
	if !bytes.Equal(page.Body, pub.RSS) {
		t.Fatal("changed copy")
	}
	check(router.ForgetProvider(ctx, pub.Name, peer))
	ask(query, "withdrawn")
}
