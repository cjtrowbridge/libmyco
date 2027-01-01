// Package myco provides an offline node lifecycle on Linux.
// A node owns at most one directory lock and starts no background work.
package myco

import (
	"context"
	"errors"
	"os"
	"sync"
	"syscall"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

// Config selects local resources. The zero value needs no filesystem access.
type Config struct {
	// DataDir names an existing directory on a filesystem supporting flock.
	// Open never creates or changes its contents.
	DataDir string
	// StorageBytes caps managed public data. Zero uses DefaultStorageBytes.
	StorageBytes int64
}

// Node is a local session. Use Open to construct one and never copy it.
type Node struct {
	transport       torlink.Owner
	bootstrapCancel context.CancelFunc
	serviceCancel   context.CancelFunc
	serviceRevoked  bool
	update          *followJob
	directory       *directory.Consensus
	suspended       bool
	mail            heldMail
	fileBytes       int
	mu              sync.Mutex
	limit           int64
	active          map[AccountID]*signer
	introductions   []Introduction
	providers       []listing
	routes          []candidate
	chats           map[[32]byte]*chat
	done            chan struct{}
	publications    chan struct{}
	once            sync.Once
	dir             *os.File
	err             error
}

// Open claims an optional directory without waiting for another owner.
// The context bounds setup only. The caller must close a successful node.
func Open(ctx context.Context, cfg Config) (*Node, error) {
	if ctx == nil {
		return nil, errors.New("myco: missing context")
	}
	err := ctx.Err()
	if err != nil {
		return nil, err
	}
	if cfg.StorageBytes < 0 {
		return nil, ErrBudget
	}
	if cfg.StorageBytes == 0 {
		cfg.StorageBytes = DefaultStorageBytes
	}
	var dir *os.File
	if cfg.DataDir != "" {
		dir, err = os.OpenFile(cfg.DataDir, syscall.O_DIRECTORY, 0)
		if err != nil {
			return nil, err
		}
		err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			err = ctx.Err()
		}
		if err != nil {
			dir.Close()
			return nil, err
		}
	}
	return &Node{done: make(chan struct{}), dir: dir, limit: cfg.StorageBytes}, nil
}

// WatchPublications returns a channel closed on the next committed
// publication, revision removal or shutdown. Subscribe before reading
// state. On wake, check Done, subscribe again and reread affected names.
// All subscribers share a signal. No events or content are queued.
func (n *Node) WatchPublications() <-chan struct{} {
	n.mu.Lock()
	defer n.mu.Unlock()
	select {
	case <-n.done:
		return n.done
	default:
	}
	if n.publications == nil {
		n.publications = make(chan struct{})
	}
	return n.publications
}

// Caller holds n.mu. Slow readers never delay a commit.
func (n *Node) publicationChanged() {
	if n.publications != nil {
		close(n.publications)
		n.publications = nil
	}
}

// Done closes when shutdown completes.
func (n *Node) Done() <-chan struct{} {
	return n.done
}

// Close releases the directory and reports the same result to all callers.
func (n *Node) Close() error {
	n.once.Do(func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.clearRoutes()
		n.mail = heldMail{}
		for id := range n.chats {
			n.dropChat(id)
		}
		for id := range n.active {
			n.forget(id)
		}
		if n.dir != nil {
			n.err = n.dir.Close()
		}
		close(n.done)
		n.publicationChanged()
	})
	return n.err
}
