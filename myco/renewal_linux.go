// Coordinate one private document worker for the installed directory.
// Local renewal deadlines and signed directory changes drive new generations.
package myco

import (
	"context"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

// Each successful call transfers a disposable local key to the worker.
// The source must honor cancellation, including during credential access.
type serviceKey func(context.Context) ([]byte, error)

func (n *Node) beginService(ctx context.Context) (context.Context, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.claimService(ctx)
}

func (n *Node) claimService(ctx context.Context) (context.Context, error) {
	err := n.serving(ctx)
	if err != nil {
		return nil, err
	}
	if n.serviceCancel != nil || !n.current(n.directory, time.Now()) {
		return nil, ErrDirectory
	}
	n.serviceRevoked = false
	ctx, n.serviceCancel = context.WithDeadline(ctx, n.directory.ValidUntil)
	return ctx, nil
}

func (n *Node) endService() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.serviceCancel()
	n.serviceCancel = nil
}

func (n *Node) runService(ctx context.Context, unlock serviceKey, docs map[[32]byte][]byte, open torlink.GuardStream) error {
	return n.runPublication(ctx, unlock, docs, open, torlink.Resources{Document: n.lookupDocument})
}

func (n *Node) runPublication(ctx context.Context, unlock serviceKey, docs map[[32]byte][]byte, open torlink.GuardStream, local torlink.Resources) error {
	if unlock == nil || open == nil || len(docs) == 0 {
		return ErrDirectory
	}
	ctx, err := n.beginService(ctx)
	if err != nil {
		return err
	}
	defer n.endService()
	return n.publishUntil(ctx, unlock, docs, open, local)
}

func (n *Node) publishUntil(ctx context.Context, unlock serviceKey, docs map[[32]byte][]byte, open torlink.GuardStream, local torlink.Resources) error {
	for ctx.Err() == nil {
		batch, err := n.signService(ctx, unlock, docs, open)
		if err != nil {
			return err
		}
		next, dispatchErr := batch.Dispatch(ctx, docs, open)
		// A directory can store a descriptor even if its reply was lost.
		// ServeDocuments refuses batches without any attempt.
		err = n.transport.ServeDocuments(ctx, batch, docs, open, local)
		batch.Close()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if dispatchErr != nil {
			return dispatchErr
		}
		if next.IsZero() || time.Now().Before(next) {
			return err
		}
	}
	return ctx.Err()
}

func (n *Node) signService(ctx context.Context, unlock serviceKey, docs map[[32]byte][]byte, open torlink.GuardStream) (*torlink.Publication, error) {
	key, err := unlock(ctx)
	defer clear(key)
	if err != nil {
		return nil, err
	}
	return n.startService(ctx, key, docs, open)
}

// documentSource must bind the guard index space to this signed digest.
// Inputs are local and immutable for the lifetime of one generation.
type documentSource func(context.Context, [32]byte) (map[[32]byte][]byte, torlink.GuardStream, error)

// Keep the slot while retiring all work for the previous directory.
// Suspension revokes this invocation even if resume races with cleanup.
func (n *Node) hostDocuments(parent context.Context, unlock serviceKey, source documentSource) error {
	if unlock == nil || source == nil {
		return ErrDirectory
	}
	n.mu.Lock()
	ctx, err := n.claimService(parent)
	epoch := n.directory
	n.mu.Unlock()
	if err != nil {
		return err
	}
	defer n.endService()
	for {
		err = n.hostEpoch(ctx, epoch, unlock, source)
		n.mu.Lock()
		if parent.Err() != nil || n.serviceRevoked || epoch == n.directory || !n.current(n.directory, time.Now()) {
			n.mu.Unlock()
			return err
		}
		n.serviceCancel()
		epoch = n.directory
		ctx, n.serviceCancel = context.WithDeadline(parent, epoch.ValidUntil)
		n.mu.Unlock()
	}
}

func (n *Node) hostEpoch(ctx context.Context, epoch *directory.Consensus, unlock serviceKey, source documentSource) error {
	docs, open, err := source(ctx, epoch.Digest)
	if err != nil {
		return err
	}
	if open == nil {
		return ErrDirectory
	}
	cache, err := n.transport.Descriptors(epoch, docs)
	if err != nil {
		return err
	}
	// A local cache must already be complete. No implicit background fetch.
	verified, err := cache.Step(ctx, nil)
	if err != nil || verified == nil {
		return ErrDirectory
	}
	return n.publishUntil(ctx, unlock, verified, open, torlink.Resources{Document: n.lookupDocument})
}
