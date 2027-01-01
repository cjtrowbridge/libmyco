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
	local := make([]byte, 32)
	rand.Read(local)
	account, err := reader.GenerateCredentials(ctx, local)
	check(err)
	check(reader.Follow(ctx, account, name))
	notice := reader.WatchPublications()
	for _, p := range []myco.Publication{first, second} {
		_, err = myco.VerifyRecord(name, p.Signed, time.Now())
		check(err)
		_, err = reader.ImportPublication(ctx, name, p.Signed, p.RSS)
		check(err)
	}
	expectNotice(notice, true)
	notice = reader.WatchPublications()
	current, err := reader.Resolve(ctx, name)
	check(err)
	if current.Root != second.Root {
		panic("slow subscriber missed revision")
	}
	check(reader.Pin(ctx, account, name, first.Sequence))
	_, err = reader.SharedPublication(ctx, name)
	if err != myco.ErrPrivate {
		panic("private subscription exposed")
	}
	check(reader.AllowSharing(ctx, account, name, first.Sequence))
	shared, err := reader.SharedPublication(ctx, name)
	check(err)
	if shared.Root != first.Root {
		panic("wrong approved copy")
	}
	check(reader.SetSuspended(ctx, true))
	policy, err := reader.Participation(ctx)
	check(err)
	if !policy.Suspended || policy.SharingGrants != 1 {
		panic("lost suspended policy")
	}
	_, err = reader.PublicDocument(ctx, "GET", "/ipns/"+name+"/")
	if err != myco.ErrSuspended {
		panic("served while suspended")
	}
	saved, err := reader.Revision(ctx, name, first.Sequence)
	check(err)
	if saved.Root != first.Root {
		panic("lost offline revision")
	}
	check(reader.StopSharing(ctx, account, name))
	check(reader.SetSuspended(ctx, false))
	_, err = reader.SharedPublication(ctx, name)
	if err != myco.ErrPrivate {
		panic("resumed revoked grant")
	}
	check(reader.AllowSharing(ctx, account, name, first.Sequence))
	_, err = reader.SharedPublication(ctx, name)
	check(err)
	_, err = reader.ImportPublication(ctx, name, first.Signed, first.RSS)
	if err != myco.ErrRollback {
		panic("accepted stale publication")
	}
	expectNotice(notice, false)
	check(reader.Close())
	expectNotice(notice, true)
	expectNotice(reader.WatchPublications(), true)
	reopened, err := myco.Open(ctx, cfg)
	check(err)
	defer reopened.Close()
	notice = reopened.WatchPublications()
	check(reopened.LoadAccount(ctx, account, local))
	claims, err := reopened.Claims(ctx, account)
	check(err)
	status, err := reopened.Retention(ctx, account, name, first.Sequence)
	check(err)
	if len(claims) != 2 || !status.Following || !status.Pinned || status.Sharing || reopened.PruneRevision(ctx, name, first.Sequence) != myco.ErrProtected {
		panic("incorrect retention after restart")
	}
	latest, err := reopened.Resolve(ctx, name)
	check(err)
	old, err := reopened.Revision(ctx, name, first.Sequence)
	check(err)
	if latest.Root != second.Root || old.Root != first.Root || latest.Feed.Posts[0].Text != "Updated" || old.Feed.Posts[0].Text != "First" {
		panic("publication changed during handoff")
	}
	check(reopened.Unpin(ctx, account, name, first.Sequence))
	expectNotice(notice, false)
	check(reopened.PruneRevision(ctx, name, first.Sequence))
	expectNotice(notice, true)
	check(reopened.Unfollow(ctx, account, name))
	check(reopened.AllowSharing(ctx, account, name, second.Sequence))
	check(reopened.StopSharing(ctx, account, name))
	usage, err := reopened.Usage(ctx)
	check(err)
	if usage.Files != 4 || usage.Bytes > usage.Limit {
		panic("storage accounting")
	}
	check(reopened.Close())
}

func expectNotice(wake <-chan struct{}, changed bool) {
	select {
	case <-wake:
		if !changed {
			panic("unexpected publication change")
		}
	default:
		if changed {
			panic("missing publication change")
		}
	}
}
