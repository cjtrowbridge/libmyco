// Exercise new IPNS publication after all starter routes are removed.
// This in-memory transport matches exact endpoints and never uses HTTP.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"time"

	"github.com/cjtrowbridge/libmyco/myco"
)

func withdrawal() {
	ctx := context.Background()
	endpoints := map[myco.Provider]*myco.Node{}
	var nodes [7]*myco.Node
	var cfg [7]myco.Config
	var hints [7]myco.Introduction
	var pins [7]myco.Provider
	var device, onion [7][32]byte
	for i := range nodes {
		dir, err := os.MkdirTemp("", "lookup-")
		check(err)
		defer os.RemoveAll(dir)
		cfg[i].DataDir = dir
		n, err := myco.Open(ctx, cfg[i])
		check(err)
		defer n.Close()
		nodes[i] = n
		if i > 4 {
			continue
		}
		rand.Read(device[i][:])
		rand.Read(onion[i][:])
		key, err := n.CreateIPFSIdentity(ctx, device[i][:])
		check(err)
		addr, err := n.CreateOnionIdentity(ctx, onion[i][:])
		check(err)
		pins[i] = myco.Provider{PeerID: key, Onion: addr}
		endpoints[pins[i]] = n
		hints[i] = myco.Introduction{Protocol: "ipfs", Port: 4001, Identity: key, Onion: addr, Expires: time.Now().Unix() + 600}
	}
	author, replica, starter, successor, cache := nodes[0], nodes[1], nodes[2], nodes[3], nodes[4]
	var ownerKey, copyKey [32]byte
	rand.Read(ownerKey[:])
	rand.Read(copyKey[:])
	owner, err := author.GenerateCredentials(ctx, ownerKey[:])
	check(err)
	holder, err := replica.GenerateCredentials(ctx, copyKey[:])
	check(err)
	name := owner.Name()
	check(replica.Follow(ctx, holder, name))
	publish := func(text string) myco.Publication {
		pub, err := author.Publish(ctx, owner, myco.Feed{Title: "Withdrawal", Description: text}, time.Now().Add(time.Hour))
		check(err)
		check(author.AllowSharing(ctx, owner, name, pub.Sequence))
		shared, err := author.SharedPublication(ctx, name)
		check(err)
		_, err = replica.ImportPublication(ctx, name, shared.Signed, shared.RSS)
		check(err)
		check(replica.AllowSharing(ctx, holder, name, pub.Sequence))
		ad, err := replica.Advertise(ctx, name, device[1][:], onion[1][:])
		check(err)
		check(cache.RememberProvider(ctx, name, pins[1].PeerID, ad))
		return pub
	}
	discover := func(search *myco.Lookup) (myco.LookupStep, error) {

		step, err := search.Next(ctx, myco.Provider{}, nil)
		for err == nil && step.Request != nil {
			var response []byte
			n := endpoints[step.Peer]
			if n != nil {
				response, err = n.RoutingReply(ctx, step.Request)
				if err != myco.ErrUnavailable {
					check(err)
				}
			}
			step, err = search.Next(ctx, step.Peer, response)
		}
		return step, err
	}
	read := func(reader *myco.Node, seed myco.Introduction, expected myco.Publication) {
		bound, err := reader.DirectoryLookup(ctx, name, []myco.Introduction{seed})
		check(err)
		result, err := discover(bound)
		check(err)
		if len(result.Providers) != 1 || result.Providers[0] != pins[1] {
			panic("incorrect source")
		}
		copy := fetchPublication(ctx, reader, endpoints[result.Providers[0]], result.Record, result.Signed)
		if !bytes.Equal(copy.Signed, expected.Signed) || !bytes.Equal(copy.RSS, expected.RSS) {
			panic("stale lookup")
		}
	}
	fixture := directoryFixture(time.Now())
	var protection, freshProtection [32]byte
	rand.Read(protection[:])
	reader := nodes[5]
	_, err = reader.InitializeTorDirectory(ctx, protection[:], fixture)
	check(err)
	rand.Read(freshProtection[:])
	_, err = nodes[6].InitializeTorDirectory(ctx, freshProtection[:], fixture)
	check(err)
	pending, err := reader.DirectoryLookup(ctx, name, hints[2:3])
	check(err)
	request, err := pending.Next(ctx, myco.Provider{}, nil)
	check(err)
	check(reader.SetSuspended(ctx, true))
	check(reader.SetSuspended(ctx, false))
	_, err = reader.RefreshTorDirectory(ctx, protection[:], fixture)
	check(err)
	_, err = pending.Next(ctx, request.Peer, nil)
	if err != myco.ErrDirectory {
		panic("continued stale directory lookup")
	}
	check(starter.SetRoutingPeers(ctx, []myco.Introduction{hints[3]}))
	check(successor.SetRoutingPeers(ctx, []myco.Introduction{hints[2], hints[4]}))
	first := publish("first")
	read(nodes[5], hints[2], first)
	check(nodes[5].Close())
	check(starter.Close())
	delete(endpoints, pins[2])
	unbound, err := myco.StartLookup(name, hints[2:3])
	check(err)
	_, err = discover(unbound)
	if err != myco.ErrUnavailable {
		panic("starter survived")
	}
	check(successor.SetRoutingPeers(ctx, []myco.Introduction{hints[4]}))
	second := publish("new after starter withdrawal")
	check(author.Close())
	delete(endpoints, pins[0])
	returning, err := myco.Open(ctx, cfg[5])
	check(err)
	defer returning.Close()
	_, err = returning.DirectoryLookup(ctx, name, hints[3:4])
	if err != myco.ErrDirectory {
		panic("trusted directory without reauthentication")
	}
	_, err = returning.RefreshTorDirectory(ctx, protection[:], fixture)
	check(err)
	read(returning, hints[3], second)
	read(nodes[6], hints[3], second)
	check(cache.ForgetProvider(ctx, name, pins[1].PeerID))
	missing, err := returning.DirectoryLookup(ctx, name, hints[3:4])
	check(err)
	_, err = discover(missing)
	if err != myco.ErrUnavailable {
		panic("withdrawn provider")
	}
}
