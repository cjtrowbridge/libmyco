// Transfer only approved snapshots after successive provider shutdowns.
// Source selection here is manual. No routing or live discovery is implied.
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
		sent, err := source.SharedPublication(ctx, name)
		check(err)
		request, err := myco.BlockRequest(sent.FeedCID)
		check(err)
		frame, err := source.BlockReply(ctx, name, request)
		check(err)
		if receiver.ImportBlockReply(ctx, sent.FeedCID, frame[:len(frame)-1]) != myco.ErrBlock {
			panic("accepted short response")
		}
		check(receiver.ImportBlockReply(ctx, sent.FeedCID, frame))
		rss, err := receiver.Block(ctx, sent.FeedCID)
		check(err)
		_, err = receiver.ImportPublication(ctx, name, sent.Signed, rss)
		check(err)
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
