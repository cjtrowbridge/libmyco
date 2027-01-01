// Look up a signed publication after shutdown through an independent cache.
// Validate query and provider bytes across fresh isolated service paths.
package channel

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco"
	"github.com/cjtrowbridge/libmyco/myco/internal/ipfs"
)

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
	a, b := devices(t)
	ask := func(req []byte, mode string) []byte {
		t.Helper()
		client, host := meetingPair(t, "block")
		route, err := plan(LocalPeer{Key: a.Expected, Onion: client.onion, Pinned: true}, blockPort)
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
			if err != ErrLink || serve != ErrLink || result != nil {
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

func TestNET002QueryShape(t *testing.T) {
	for _, raw := range [][]byte{nil, make([]byte, 49), make([]byte, 39), []byte("CONNECT example.org:80")} {
		_, err := new(Route).Query(t.Context(), nil, BlockPeer{}, raw)
		if err != ErrLink {
			t.Fatal("invalid query")
		}
	}
}

func TestNET002RoutingDenied(t *testing.T) {
	ctx := t.Context()
	a, b := devices(t)
	for _, raw := range [][]byte{{255}, {38, 8, 2}, {1, 0}} {
		client, host := meetingPair(t, "block")
		done := make(chan error, 1)
		go func() {
			done <- host.ServeQuery(ctx, b, func(context.Context, []byte) ([]byte, error) {
				t.Error("invalid query dispatched")
				return nil, ErrLink
			})
		}()
		r, _ := plan(LocalPeer{Onion: client.onion, Key: a.Expected}, blockPort)
		err := r.client(ctx, client, blockPort, a.Expected, func(s *shortStream) error {
			conn, err := ipfs.Negotiate(ctx, s, a.Host, a.Expected, false, ipfs.Kademlia)
			if err != nil {
				return err
			}
			_, err = conn.Write(raw)
			return err
		})
		if err != nil || <-done != ErrLink {
			t.Fatal(err)
		}
	}
}
