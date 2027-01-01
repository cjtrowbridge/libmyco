// Obtain a first or replacement directory through a locally pinned Tor seed.
// No socket creation or fallback. Only the caller can request an attempt.
package myco

import (
	"context"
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
