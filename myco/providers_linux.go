// Hold temporary IPFS provider information apart from subscriptions.
// Only explicit advertisements are eligible for terminal lookup replies.
package myco

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"time"
)

// Advertisement carries an original signed IPNS record and one ADD_PROVIDER.
type Advertisement struct {
	Signed, Message []byte
}

type listing struct {
	record      Record
	peer        Provider
	raw, signed []byte
	until       time.Time
}

// Advertise explicitly authorizes linking a shared feed to this installation.
// The caller supplies the IPFS and onion protection keys separately.
func (n *Node) Advertise(ctx context.Context, name string, device, onion []byte) (Advertisement, error) {
	peer, err := n.IPFSPeerID(ctx, device)
	if err != nil {
		return Advertisement{}, err
	}
	address, err := n.OnionAddress(ctx, onion)
	if err != nil {
		return Advertisement{}, err
	}
	p, err := n.SharedPublication(ctx, name)
	if err != nil {
		return Advertisement{}, err
	}
	if p.Archived {
		return Advertisement{}, ErrExpired
	}
	key, _ := rootKey(p.Root)
	id, _ := nameKey(peer)
	msg := protoBytes(route(addProvider, key), 74, providerPeer(id, address))
	return Advertisement{p.Signed, framed(msg)}, nil
}

// RememberProvider takes sender from independent transport authentication.
// Never take it from the message itself. This stores hints, not content.
func (n *Node) RememberProvider(ctx context.Context, name, sender string, a Advertisement) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.serving(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	r, err := VerifyRecord(name, a.Signed, now)
	if err != nil {
		return err
	}
	key, err := rootKey(r.Root)
	if err != nil || r.Sequence == 0 {
		return ErrRecord
	}
	body, ok := bytes.CutPrefix(unframe(a.Message), route(addProvider, key))
	raw, extra := protoTake(body, 74)
	p, err := parseProvider(raw)
	if err != nil || !ok || len(extra) != 0 || p.PeerID != sender {
		return ErrRouting
	}
	n.expireProviders(now)
	count := 0
	for _, old := range n.providers {
		if old.peer.PeerID == sender && old.peer.Onion != p.Onion {
			return ErrConflict
		}
		if old.record.Name != name {
			continue
		}
		if old.record.Sequence > r.Sequence {
			return ErrRollback
		}
		if old.record.Sequence == r.Sequence && !bytes.Equal(a.Signed, old.signed) {
			return ErrConflict
		}
		if old.record.Sequence == r.Sequence && old.peer.PeerID != sender {
			count++
		}
	}
	if count >= 20 {
		return ErrBudget
	}
	n.providers = slices.DeleteFunc(n.providers, func(old listing) bool {
		return old.record.Name == name && (old.record.Sequence < r.Sequence || old.peer.PeerID == sender)
	})
	if len(n.providers) >= 64 {
		return ErrBudget
	}
	r.Name = strings.Clone(name)
	n.providers = append(n.providers, listing{r, p, bytes.Clone(raw), bytes.Clone(a.Signed), now.Add(30 * time.Minute)})
	return nil
}

func (n *Node) expireProviders(now time.Time) {
	n.providers = slices.DeleteFunc(n.providers, func(p listing) bool {
		return !now.Before(p.until) || !now.Before(p.record.Expires)
	})
}

// ForgetProvider removes this routing node's cached hint for a peer and feed.
func (n *Node) ForgetProvider(ctx context.Context, name, sender string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return err
	}
	n.providers = slices.DeleteFunc(n.providers, func(p listing) bool {
		return p.peer.PeerID == sender && p.record.Name == name
	})
	return nil
}

// RoutingReply answers only a terminal lookup from still-current listings.
func (n *Node) RoutingReply(ctx context.Context, request []byte) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.serving(ctx)
	if err != nil {
		return nil, err
	}
	msg := unframe(request)
	if len(msg) < 2 || len(msg) > 48 || msg[0] != 8 || msg[1] != valueQuery && msg[1] != providerQuery {
		return nil, ErrRouting
	}
	key, extra := protoTake(msg[2:], 18)
	if len(key) == 0 || len(extra) != 0 {
		return nil, ErrRouting
	}
	n.expireProviders(time.Now())
	var answer []byte
	seen := make(map[string]bool)
	for _, p := range n.providers {
		if msg[1] == valueQuery {
			expected, _ := valueKey(p.record.Name)
			if bytes.Equal(expected, key) {
				return valueAnswer(expected, p.signed), nil
			}
		} else {
			expected, _ := rootKey(p.record.Root)
			if bytes.Equal(expected, key) && len(seen) < 20 && !seen[p.peer.PeerID] {
				seen[p.peer.PeerID] = true
				answer = protoBytes(answer, 74, p.raw)
			}
		}
	}
	if len(answer) == 0 {
		return n.referrals(msg, key, time.Now().Unix())
	}
	return framed(append(bytes.Clone(msg), answer...)), nil
}
