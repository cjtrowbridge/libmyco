// Pause participant-facing operations without closing the local store.
// The host retains control over suspension. No method starts networking.
package myco

import (
	"context"
	"errors"
	"time"
)

var ErrSuspended = errors.New("myco: participation suspended")

// Participation reports local policy and unexpired hint counts only.
// Counts imply neither connectivity nor permission to share a subscription.
type Participation struct {
	Suspended                                          bool
	Introductions, Referrals, Providers, SharingGrants int
}

func (n *Node) Participation(ctx context.Context) (Participation, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return Participation{}, err
	}
	now := time.Now()
	n.expireProviders(now)
	p := Participation{Suspended: n.suspended, Providers: len(n.providers)}
	for _, hint := range n.introductions {
		if hint.Expires > now.Unix() {
			p.Introductions++
		}
	}
	for _, r := range n.routes {
		if r.expires > now.Unix() {
			p.Referrals++
		}
	}
	for _, a := range n.active {
		p.SharingGrants += len(a.grants)
	}
	return p, nil
}

// SetSuspended ends sessions and drops transient routes on suspension.
// Resume requires fresh introductions and sessions. Existing local grants,
// pins, unlocked identities and unexpired mailbox contents survive.
func (n *Node) SetSuspended(ctx context.Context, suspended bool) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return err
	}
	n.suspended = suspended
	if suspended {
		n.clearRoutes()
		for _, c := range n.chats {
			c.announce = announcement{}
			for key := range c.sessions {
				c.endSession(key)
			}
		}
	}
	return nil
}

func (n *Node) clearRoutes() {
	if n.update != nil {
		n.update.cancel()
	}
	if n.serviceCancel != nil {
		n.serviceRevoked = true
		n.serviceCancel()
	}
	if n.bootstrapCancel != nil {
		n.bootstrapCancel()
	}
	n.introductions = nil
	n.routes = nil
	n.transport.Retire()
	n.directory = nil
	n.providers = nil
}

func (n *Node) serving(ctx context.Context) error {
	err := n.check(ctx)
	if err == nil && n.suspended {
		return ErrSuspended
	}
	return err
}
