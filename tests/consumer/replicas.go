// Transfer only approved snapshots after successive provider shutdowns.
// Select a provider through separate terminal caches on an isolated fixture.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"time"

	"github.com/cjtrowbridge/libmyco/myco"
)

func replicas() {
	ctx := context.Background()
	var nodes []*myco.Node
	var owners []myco.AccountID
	var keys [][]byte
	var peers []myco.Provider
	endpoints := map[myco.Provider]*myco.Node{}
	var routers []*myco.Node
	for range 2 {
		root, err := os.MkdirTemp("", "libmyco-routing-")
		check(err)
		defer os.RemoveAll(root)
		router, err := myco.Open(ctx, myco.Config{DataDir: root})
		check(err)
		defer router.Close()
		routers = append(routers, router)
	}
	for range 4 {
		dir, err := os.MkdirTemp("", "libmyco-copy-")
		check(err)
		defer os.RemoveAll(dir)
		n, err := myco.Open(ctx, myco.Config{DataDir: dir})
		check(err)
		defer n.Close()
		key := make([]byte, 32)
		rand.Read(key)
		id, err := n.GenerateCredentials(ctx, key)
		check(err)
		peer, err := n.CreateIPFSIdentity(ctx, key)
		check(err)
		address, err := n.CreateOnionIdentity(ctx, key)
		check(err)
		route := myco.Provider{PeerID: peer, Onion: address}
		peers = append(peers, route)
		endpoints[route] = n
		keys = append(keys, key)
		nodes = append(nodes, n)
		owners = append(owners, id)
	}
	author := nodes[0]
	f := myco.Feed{Title: "Copy", Description: "Public data", Posts: []myco.Post{{ID: "stable", Text: "Public"}}}
	expiry := time.Now().Add(time.Hour)
	original, err := author.Publish(ctx, owners[0], f, expiry)
	check(err)
	name := original.Name
	check(author.AllowSharing(ctx, owners[0], name, original.Sequence))
	path := "/ipns/" + name + "/"
	css, err := author.PublicDocument(ctx, "GET", path+original.StyleName)
	check(err)
	for i := 1; i < len(nodes); i++ {
		source := nodes[i-1]
		receiver := nodes[i]
		check(receiver.Follow(ctx, owners[i], name))
		_, err = receiver.Resolve(ctx, name)
		if !os.IsNotExist(err) {
			panic("unexpected initial replica")
		}
		ad, err := source.Advertise(ctx, name, keys[i-1], keys[i-1])
		check(err)
		for _, router := range routers {
			check(router.RememberProvider(ctx, name, peers[i-1].PeerID, ad))
		}
		if i == 1 {
			router := routers[0]
			policy, err := router.Participation(ctx)
			check(err)
			if policy.Providers != 1 {
				panic("missing provider policy")
			}
			check(router.SetSuspended(ctx, true))
			check(router.SetSuspended(ctx, false))
			ask, err := myco.ValueRequest(name)
			check(err)
			_, err = router.RoutingReply(ctx, ask)
			if err != myco.ErrUnavailable {
				panic("stale provider after resume")
			}
			check(router.RememberProvider(ctx, name, peers[i-1].PeerID, ad))
		}
		if i == 2 {
			check(routers[0].Close())
			routers = routers[1:]
		}
		sent := retrieve(ctx, receiver, routers[0], name, func(p myco.Provider) *myco.Node {
			return endpoints[p]
		})
		for _, router := range routers {
			check(router.ForgetProvider(ctx, name, peers[i-1].PeerID))
			ask, err := myco.ValueRequest(name)
			check(err)
			_, err = router.RoutingReply(ctx, ask)
			if err != myco.ErrUnavailable {
				panic("missing source claimed")
			}
		}
		delete(endpoints, peers[i-1])
		check(source.Close())
		_, err = source.SharedPublication(ctx, name)
		if err != myco.ErrClosed {
			panic("departed provider served data")
		}
		check(receiver.Pin(ctx, owners[i], name, sent.Sequence))
		_, err = receiver.PublicDocument(ctx, "GET", path)
		if err != myco.ErrPrivate {
			panic("pin leaked")
		}
		check(receiver.AllowSharing(ctx, owners[i], name, sent.Sequence))
		page, err := receiver.PublicDocument(ctx, "GET", path)
		check(err)
		style, err := receiver.PublicDocument(ctx, "GET", path+original.StyleName)
		check(err)
		copy, err := receiver.Resolve(ctx, name)
		check(err)
		if copy.Root != original.Root || !bytes.Equal(copy.Signed, original.Signed) || !bytes.Equal(page.Body, original.RSS) || !bytes.Equal(style.Body, css.Body) {
			panic("replica changed provenance or presentation")
		}
	}
	last := nodes[3]
	check(last.StopSharing(ctx, owners[3], name))
	_, err = last.PublicDocument(ctx, "GET", path)
	if err != myco.ErrPrivate {
		panic("withdrawn publication still served")
	}
}

// Reader input is the trusted name, an independent routing peer and a
// simulated transport that can deliver only to an exact device and address.
func retrieve(ctx context.Context, receiver, router *myco.Node, name string, connect func(myco.Provider) *myco.Node) myco.Publication {
	query, err := myco.ValueRequest(name)
	check(err)
	value, err := router.RoutingReply(ctx, query)
	check(err)
	record, signed, err := myco.ReadValue(name, value)
	check(err)
	ask, err := myco.ProviderRequest(record.Root)
	check(err)
	routes, err := router.RoutingReply(ctx, ask)
	check(err)
	providers, err := myco.ReadProviders(record.Root, routes)
	check(err)
	if len(providers) != 1 {
		panic("unexpected provider count")
	}
	source := connect(providers[0])
	if source == nil {
		panic("unknown peer")
	}
	return fetchPublication(ctx, receiver, source, record, signed)
}

func fetchPublication(ctx context.Context, receiver, source *myco.Node, record myco.Record, signed []byte) myco.Publication {
	name := record.Name
	fetch := func(id string) []byte {
		request, err := myco.BlockRequest(id)
		check(err)
		frame, err := source.BlockReply(ctx, name, request)
		check(err)
		if receiver.ImportBlockReply(ctx, id, frame[:len(frame)-1]) != myco.ErrBlock {
			panic("accepted short response")
		}
		check(receiver.ImportBlockReply(ctx, id, frame))
		block, err := receiver.Block(ctx, id)
		check(err)
		return block
	}
	cid, err := myco.FeedBlock(record.Root, fetch(record.Root))
	check(err)
	result, err := receiver.ImportPublication(ctx, name, signed, fetch(cid))
	check(err)
	return result
}
