// Fetch a followed name from one locally selected authenticated replica.
// Stage two bounded replies in memory. Only a complete publication may commit.
package myco

import (
	"bytes"
	"context"
	"slices"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
	"github.com/cjtrowbridge/libmyco/myco/internal/ipfs"
)

type followJob struct {
	id     AccountID
	name   string
	cancel context.CancelFunc
}

func (n *Node) finishFollow() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.update = nil
}

// Caller holds the node lock. Recheck the actual claim and account session
// before each request and again under the commit lock.
func (n *Node) following(ctx context.Context, id AccountID, name string, epoch *directory.Consensus, session *signer) error {
	s, err := n.account(ctx, id, name)
	if err != nil {
		return err
	}
	if s != session || n.suspended || !n.current(epoch, time.Now()) {
		return ErrDirectory
	}
	ok, err := n.claimed(claimFile(id, name, "follow"))
	if err != nil {
		return err
	}
	if !ok {
		return ErrPrivate
	}
	return nil
}

// The host supplies an independent name and a specific approved destination.
// A lookup result by itself does not authorize a connection.
func (n *Node) syncFollow(ctx context.Context, id AccountID, name string, result LookupStep, source Introduction, device []byte, contact *torlink.Contact, docs map[[32]byte][]byte, open torlink.GuardStream) (Publication, error) {
	path := followPath{source, device, contact, docs, open}
	return n.runFollow(ctx, id, name, path, nil, result)
}

// The device, provider pin and streams come from the local scheduler.
type followPath struct {
	source  Introduction
	device  []byte
	contact *torlink.Contact
	docs    map[[32]byte][]byte
	open    torlink.GuardStream
}

func includesSource(result LookupStep, source Introduction) bool {
	return len(result.Providers) <= 20 && result.Request == nil && slices.Contains(result.Providers, Provider{source.Identity, source.Onion})
}

// A local router pin selects a two-request lookup. Without it require a
// previously completed result. No reply can authorize a new destination.
func (n *Node) runFollow(ctx context.Context, id AccountID, name string, path followPath, router *Introduction, result LookupStep) (Publication, error) {
	var empty Publication
	source := path.source
	now := time.Now().Unix()
	if ctx == nil || !hint(source, now) || router == nil && !includesSource(result, source) || router != nil && !hint(*router, now) {
		return empty, ErrIntroduction
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(min(source.Expires, now+90), 0))
	defer cancel()
	n.mu.Lock()
	epoch, session := n.directory, n.active[id]
	err := n.following(ctx, id, name, epoch, session)
	if err == nil {
		if n.update != nil {
			err = ErrBudget
		} else {
			n.update = &followJob{id, name, cancel}
		}
	}
	n.mu.Unlock()
	if err != nil {
		return empty, err
	}
	defer n.finishFollow()
	if router != nil {
		result, err = n.lookupFollow(ctx, name, *router, path)
		if err != nil {
			return empty, err
		}
		if !includesSource(result, source) {
			return empty, ErrIntroduction
		}
	}
	if len(result.Signed) > recordLimit {
		return empty, ErrRecord
	}
	signed := bytes.Clone(result.Signed)
	record, err := VerifyRecord(name, signed, time.Now())
	if err != nil {
		return empty, err
	}
	if result.Record != record || record.Sequence == 0 {
		return empty, ErrRecord
	}
	ctx, stop := context.WithDeadline(ctx, record.Expires)
	defer stop()
	n.mu.Lock()
	err = n.following(ctx, id, name, epoch, session)
	var prior Publication
	if err == nil {
		prior, err = n.priorPublication(record, signed, time.Now())
	}
	n.mu.Unlock()
	if err != nil || prior.Signed != nil {
		return prior, err
	}
	read := func(cid string) ([]byte, error) {
		n.mu.Lock()
		err := n.following(ctx, id, name, epoch, session)
		n.mu.Unlock()
		if err != nil {
			return nil, err
		}
		request, err := BlockRequest(cid)
		if err != nil {
			return nil, err
		}
		reply, err := n.exchangeIPFS(ctx, path.device, source, path.contact, path.docs, path.open, epoch, ipfs.Bitswap, request)
		if err != nil {
			return nil, err
		}
		return blockPayload(cid, reply)
	}
	root, err := read(record.Root)
	if err != nil {
		return empty, err
	}
	cid, err := FeedBlock(record.Root, root)
	if err != nil {
		return empty, err
	}
	// Let the remote service replenish the used slot on its own schedule.
	err = waitForSlot(ctx)
	if err != nil {
		return empty, err
	}
	data, err := read(cid)
	if err != nil {
		return empty, err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	err = n.following(ctx, id, name, epoch, session)
	if err != nil {
		return empty, err
	}
	return n.importPublication(ctx, name, signed, data)
}

func waitForSlot(ctx context.Context) error {
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (n *Node) lookupFollow(ctx context.Context, name string, router Introduction, path followPath) (LookupStep, error) {
	ctx, stop := context.WithDeadline(ctx, time.Unix(router.Expires, 0))
	defer stop()
	lookup, err := n.DirectoryLookup(ctx, name, []Introduction{router})
	if err != nil {
		return LookupStep{}, err
	}
	first, err := lookup.Next(ctx, Provider{}, nil)
	if err != nil {
		return LookupStep{}, err
	}
	var contact torlink.Contact
	visit := func() (LookupStep, error) {
		return lookup.visit(ctx, path.device, router, &contact, path.docs, path.open)
	}
	next, err := visit()
	if err != nil {
		return LookupStep{}, err
	}
	if next.Peer != first.Peer || next.Request == nil {
		return LookupStep{}, ErrRouting
	}
	err = waitForSlot(ctx)
	if err != nil {
		return LookupStep{}, err
	}
	return visit()
}
