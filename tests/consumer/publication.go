// Verify offline signed publication between isolated installations.
// Pass only public bytes to the second consumer and exercise stale delivery.
package main

import (
	"context"
	"crypto/rand"
	"os"
	"time"

	"github.com/cjtrowbridge/libmyco/myco"
)

func publications() {
	ctx := context.Background()
	a, err := os.MkdirTemp("", "libmyco-author-")
	check(err)
	defer os.RemoveAll(a)
	b, err := os.MkdirTemp("", "libmyco-reader-")
	check(err)
	defer os.RemoveAll(b)
	writer, err := myco.Open(ctx, myco.Config{DataDir: a})
	check(err)
	defer writer.Close()
	key := make([]byte, 32)
	rand.Read(key)
	id, err := writer.GenerateCredentials(ctx, key)
	check(err)
	feed := myco.Feed{Title: "Field Notes", Description: "Synthetic feed", Posts: []myco.Post{{ID: "one", Text: "First"}}}
	expiry := time.Now().Add(time.Hour)
	first, err := writer.Publish(ctx, id, feed, expiry)
	check(err)
	feed.Posts = []myco.Post{{ID: "one", Text: "Updated"}}
	second, err := writer.Publish(ctx, id, feed, expiry)
	check(err)
	check(writer.Close())
	cfg := myco.Config{DataDir: b}
	reader, err := myco.Open(ctx, cfg)
	check(err)
	defer reader.Close()
	name := id.Name()
	for _, p := range []myco.Publication{first, second} {
		_, err = myco.VerifyRecord(name, p.Signed, time.Now())
		check(err)
		_, err = reader.ImportPublication(ctx, name, p.Signed, p.RSS)
		check(err)
	}
	_, err = reader.ImportPublication(ctx, name, first.Signed, first.RSS)
	if err != myco.ErrRollback {
		panic("accepted stale publication")
	}
	check(reader.Close())
	reopened, err := myco.Open(ctx, cfg)
	check(err)
	defer reopened.Close()
	latest, err := reopened.Resolve(ctx, name)
	check(err)
	old, err := reopened.Revision(ctx, name, first.Sequence)
	check(err)
	if latest.Root != second.Root || old.Root != first.Root || latest.Feed.Posts[0].Text != "Updated" || old.Feed.Posts[0].Text != "First" {
		panic("publication changed during handoff")
	}
	check(reopened.Close())
}
