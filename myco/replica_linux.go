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
	var empty Publication
	if len(result.Providers) > 20 || result.Request != nil || !hint(source, time.Now().Unix()) || !slices.Contains(result.Providers, Provider{source.Identity, source.Onion}) {
		return empty, ErrIntroduction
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
	end := min(record.Expires.Unix(), source.Expires, time.Now().Unix()+90)
	ctx, cancel := context.WithDeadline(ctx, time.Unix(end, 0))
	defer cancel()
	n.mu.Lock()
	epoch, session := n.directory, n.active[id]
	err = n.following(ctx, id, name, epoch, session)
	var prior Publication
	if err == nil {
		prior, err = n.priorPublication(record, signed, time.Now())
	}
	if err == nil && prior.Signed == nil {
		if n.update != nil {
			err = ErrBudget
		} else {
			n.update = &followJob{id, name, cancel}
			defer n.finishFollow()
		}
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
		reply, err := n.exchangeIPFS(ctx, device, source, contact, docs, open, epoch, ipfs.Bitswap, request)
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
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return empty, ctx.Err()
	case <-timer.C:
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
