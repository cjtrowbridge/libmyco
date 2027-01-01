// Obtain a first or replacement directory through a locally pinned Tor seed.
// No socket creation or fallback. Only the caller can request an attempt.
package myco

import (
	"context"
	"slices"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
)

func (n *Node) bootstrapDirectory(ctx context.Context, key []byte, authorities []string, initialize bool, seed torlink.DirectorySeed) (DirectoryStatus, error) {
	ctx, pins, err := n.beginBootstrap(ctx, key, authorities, initialize)
	if err != nil {
		return DirectoryStatus{}, err
	}
	defer n.finishBootstrap()
	doc, certs, err := seed.Initial(ctx, pins)
	if err != nil {
		return DirectoryStatus{}, err
	}
	input := TorDirectory{Authorities: pins, Certificates: certs, Consensus: doc}
	return n.acceptDirectory(ctx, key, input, initialize, nil)
}

func (n *Node) beginBootstrap(ctx context.Context, key []byte, authorities []string, initialize bool) (context.Context, []string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.serving(ctx)
	if err != nil {
		return nil, nil, err
	}
	if n.bootstrapCancel != nil || n.current(n.directory, time.Now()) {
		return nil, nil, ErrDirectory
	}
	aead, pins, aad, err := guardProtection(key, authorities)
	if err != nil {
		return nil, nil, err
	}
	_, err = n.priorGuards(aead, aad, initialize)
	if err != nil {
		return nil, nil, err
	}
	ctx, n.bootstrapCancel = context.WithTimeout(ctx, time.Minute)
	return ctx, pins, nil
}

func (n *Node) finishBootstrap() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.bootstrapCancel()
	n.bootstrapCancel = nil
}

// scheduleRefresh waits for signed freshness to lapse before one guarded
// attempt. Use the cold-start slot so retirement also interrupts key access.
func (n *Node) scheduleRefresh(parent context.Context, pins []string, unlock serviceKey, source documentSource) (DirectoryStatus, error) {
	var empty DirectoryStatus
	if unlock == nil || source == nil || len(pins) == 0 || len(pins) > 32 {
		return empty, ErrDirectory
	}
	n.mu.Lock()
	err := n.serving(parent)
	if err != nil {
		n.mu.Unlock()
		return empty, err
	}
	epoch := n.directory
	if n.bootstrapCancel != nil || !n.current(epoch, time.Now()) {
		n.mu.Unlock()
		return empty, ErrDirectory
	}
	ctx, cancel := context.WithDeadline(parent, epoch.ValidUntil)
	n.bootstrapCancel = cancel
	n.mu.Unlock()
	defer n.finishBootstrap()
	trust := TorDirectory{Authorities: slices.Clone(pins)}
	timer := time.NewTimer(time.Until(epoch.FreshUntil))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		return empty, ctx.Err()
	}
	if ctx.Err() != nil || !time.Now().Before(epoch.ValidUntil) {
		return empty, ErrDirectory
	}
	attempt, stop := context.WithTimeout(ctx, time.Minute)
	defer stop()
	docs, open, err := source(attempt, epoch.Digest)
	if err != nil || open == nil || len(docs) == 0 || attempt.Err() != nil {
		return empty, ErrDirectory
	}
	key, err := unlock(attempt)
	defer clear(key)
	if err != nil {
		return empty, err
	}
	return n.refreshFromGuard(attempt, key, trust, docs, open)
}
