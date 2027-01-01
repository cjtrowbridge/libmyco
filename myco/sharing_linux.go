// Restrict public read access to snapshots explicitly approved this session.
// No grant initiates transport, publishes a listing or exposes attachments.
package myco

import (
	"context"
	"errors"
	"time"
)

var ErrPrivate = errors.New("myco: no approved local snapshot")

// AllowSharing approves one verified revision per account and name.
// A newer import never inherits this grant. Locking the account clears it.
func (n *Node) AllowSharing(ctx context.Context, id AccountID, name string, seq uint64) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	s, err := n.account(ctx, id, name)
	if err != nil {
		return err
	}
	_, err = n.revision(name, seq, time.Now())
	if err != nil {
		return err
	}
	if s.grants == nil {
		s.grants = make(map[string]uint64)
	}
	s.grants[name] = seq
	return nil
}

// StopSharing revokes this account's grant for a feed without affecting pins.
func (n *Node) StopSharing(ctx context.Context, id AccountID, name string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	s, err := n.account(ctx, id, name)
	if err != nil {
		return err
	}
	delete(s.grants, name)
	return nil
}

func (n *Node) granted(name string, seq uint64) bool {
	for _, s := range n.active {
		grant, ok := s.grants[name]
		if ok && grant == seq {
			return true
		}
	}
	return false
}

// SharedPublication returns only the newest explicitly approved local copy.
// Unknown and unapproved names produce the same error.
func (n *Node) SharedPublication(ctx context.Context, name string) (Publication, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.serving(ctx)
	if err != nil {
		return Publication{}, err
	}
	return n.shared(name)
}

func (n *Node) shared(name string) (Publication, error) {
	var newest uint64
	found := false
	for _, s := range n.active {
		grant, ok := s.grants[name]
		if ok {
			newest = max(newest, grant)
			found = true
		}
	}
	if !found {
		return Publication{}, ErrPrivate
	}
	return n.revision(name, newest, time.Now())
}
