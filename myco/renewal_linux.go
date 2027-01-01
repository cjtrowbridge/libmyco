// Coordinate one private document worker for the installed directory.
// Only a local deadline may trigger a new signing credential request.
package myco

import (
	"context"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
)

// Each successful call transfers a disposable local key to the worker.
// The source must honor cancellation, including during credential access.
type serviceKey func(context.Context) ([]byte, error)

func (n *Node) beginService(ctx context.Context) (context.Context, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.serving(ctx)
	if err != nil {
		return nil, err
	}
	if n.serviceCancel != nil || !n.current(n.directory, time.Now()) {
		return nil, ErrDirectory
	}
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
