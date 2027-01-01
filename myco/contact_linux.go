// A local decision binds a Tox public key across changes of nospam.
// No network event, public profile or directory hint authorizes messaging.
package myco

import (
	"context"

	"maps"
	"strings"
)

type ContactState byte

const (
	Unknown ContactState = iota
	Approved
	Blocked
)

func (n *Node) contact(ctx context.Context, owner, peer string) (*chat, [32]byte, [32]byte, error) {
	var empty [32]byte
	err := n.check(ctx)
	if err != nil {
		return nil, empty, empty, err
	}
	id, err := toxKey(owner)
	if err != nil {
		return nil, empty, empty, err
	}
	c := n.chats[id]
	if c == nil || toxAddress(id, c.nospam) != strings.ToUpper(owner) {
		return nil, empty, empty, ErrLocked
	}
	key, err := toxKey(peer)
	if err != nil || key == id {
		return nil, empty, empty, ErrContact
	}
	return c, id, key, nil
}

func (n *Node) Contact(ctx context.Context, owner, peer string) (ContactState, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	c, _, key, err := n.contact(ctx, owner, peer)
	if err != nil {
		return Unknown, err
	}
	return c.contacts[key], nil
}

// SetContact records host consent. Use Unknown to refuse, remove or explicitly
// unblock. Transitioning directly from Blocked to Approved is forbidden.
func (n *Node) SetContact(ctx context.Context, owner, peer string, state ContactState) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	c, id, key, err := n.contact(ctx, owner, peer)
	if err != nil {
		return err
	}
	if state > Blocked || state == Approved && c.contacts[key] == Blocked {
		return ErrContact
	}
	if state == c.contacts[key] {
		return nil
	}
	if state == Approved && !validExchange(c.secret, key) {
		return ErrContact
	}
	next := maps.Clone(c.contacts)
	if state == Unknown {
		delete(next, key)
	} else {
		next[key] = state
	}
	if len(next) > maxContacts {
		return ErrBudget
	}
	pending := chat{secret: c.secret, local: c.local, nospam: c.nospam}
	defer clear(pending.secret[:])
	defer clear(pending.local[:])
	pending.contacts = next
	pending.grant = c.grant
	if pending.grant.peer == key {
		pending.grant = grant{}
	}
	err = n.replaceLocal(ctx, chatFile(id), pending.seal(id))
	if err != nil {
		n.dropChat(id)
		return err
	}
	c.endSession(key)
	c.announce = announcement{}
	c.contacts = next
	c.grant = pending.grant
	return nil
}
