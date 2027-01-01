// Trial fixed, mutually approved groups on authenticated pair sessions.
// A membership change retires the old sessions. No forwarding or group key.
package myco

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
)

const groupPacket = 191
const MaxGroupText = MaxText - 32

var ErrGroup = errors.New("myco: inactive or mismatched private group")

// Group binds one local identity to 2 through 7 other approved contacts.
// Each contact must independently join using the same fresh invitation.
type Group struct {
	id      [32]byte
	peers   []*ToxSession
	retired bool
}

// JoinGroup uses a host-provisioned, random invitation and a fixed roster.
// Each pair must have a fresh confirmed session dedicated to this group.
func JoinGroup(ctx context.Context, invitation [32]byte, peers ...*ToxSession) (*Group, error) {
	if invitation == [32]byte{} || len(peers) < 2 || len(peers) > 7 || peers[0] == nil || peers[0].node == nil {
		return nil, ErrGroup
	}
	n := peers[0].node
	n.mu.Lock()
	defer n.mu.Unlock()
	keys := [][32]byte{peers[0].owner}
	var sessions []*session
	for _, p := range peers {
		if p == nil || p.node != n || p.owner != keys[0] || slices.Contains(keys, p.peer) {
			return nil, ErrGroup
		}
		s, err := p.data(ctx)
		if err != nil {
			return nil, err
		}
		if !s.confirmed || !s.offered || s.group != nil || s.sent != 0 || s.received != 0 {
			return nil, ErrGroup
		}
		keys = append(keys, p.peer)
		sessions = append(sessions, s)
	}
	slices.SortFunc(keys, func(a, b [32]byte) int {
		return bytes.Compare(a[:], b[:])
	})
	raw := append([]byte("libmyco group v1\x00"), invitation[:]...)
	for _, k := range keys {
		raw = append(raw, k[:]...)
	}
	g := &Group{id: sha256.Sum256(raw), peers: slices.Clone(peers)}
	for _, s := range sessions {
		s.group = g
	}
	return g, nil
}

// Send queues one lossless packet per member in JoinGroup order, or none.
// Receipts and retries belong to the corresponding pair session.
func (g *Group) Send(ctx context.Context, text string) ([]Outbound, error) {
	if g == nil || len(g.peers) == 0 || len(text) > MaxGroupText || !validMessage([]byte(text)) {
		return nil, ErrGroup
	}
	n := g.peers[0].node
	n.mu.Lock()
	defer n.mu.Unlock()
	if g.retired {
		return nil, ErrGroup
	}
	var sessions []*session
	for _, p := range g.peers {
		s, err := p.data(ctx)
		if err != nil {
			return nil, err
		}
		if s.group != g {
			return nil, ErrGroup
		}
		if s.pending != nil {
			return nil, ErrPending
		}
		sessions = append(sessions, s)
	}
	data := append([]byte{groupPacket}, g.id[:]...)
	data = append(data, text...)
	defer clear(data)
	var result []Outbound
	for _, s := range sessions {
		out, _ := s.queue(data)
		result = append(result, out)
	}
	return result, nil
}

func (s *session) groupText(data []byte, event *ChatEvent) error {
	g := s.group
	if g == nil || g.retired || len(data) <= 33 || !bytes.Equal(data[1:33], g.id[:]) || !validMessage(data[33:]) {
		return ErrGroup
	}
	event.Group = g
	event.Text = string(data[33:])
	return nil
}

// Leave ends all local group sessions, including unacknowledged messages.
// Other participants must retire their own sessions before regrouping.
func (g *Group) Leave() {
	if g == nil || len(g.peers) == 0 {
		return
	}
	n := g.peers[0].node
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, p := range g.peers {
		c := n.chats[p.owner]
		if c != nil && c.sessions[p.peer] != nil && c.sessions[p.peer].group == g {
			c.endSession(p.peer)
		}
	}
}
