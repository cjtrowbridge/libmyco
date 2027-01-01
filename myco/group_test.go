// Exercise explicit membership and independent encrypted delivery.
// Model partition and revocation without a group server or network.
package myco

import (
	"context"
	"strings"
	"testing"
)

func thirdParty(t *testing.T, x *ToxSession, a string) (*ToxSession, *ToxSession, string) {
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	b, err := n.CreateToxIdentity(ctx, randomKey())
	requireOK(t, err)
	requireOK(t, n.SetContact(ctx, b, a, Approved))
	requireOK(t, x.node.SetContact(ctx, a, b, Approved))
	k, err := n.ToxDHTKey(ctx, b)
	requireOK(t, err)
	l, err := x.node.ToxDHTKey(ctx, a)
	requireOK(t, err)
	p, err := x.node.OpenToxSession(ctx, a, b, k, true)
	requireOK(t, err)
	q, err := n.OpenToxSession(ctx, b, a, l, false)
	requireOK(t, err)
	confirmPair(t, p, q)
	return p, q, b
}

func TestMSG005Group(t *testing.T) {
	ctx := t.Context()
	x, y, a, b := sessionPair(t)
	p, q, c := thirdParty(t, x, a)
	r, u, _ := thirdParty(t, y, b)
	invite := [32]byte{1}
	for _, peers := range [][]*ToxSession{{}, {nil, p}, {x, p}, {p, p}, {p, y}, {p, nil}, {p, &ToxSession{node: p.node, owner: p.owner}}} {
		_, err := JoinGroup(ctx, invite, peers...)
		if err == nil {
			t.Fatal("invalid roster")
		}
	}
	confirmPair(t, x, y)
	g, err := JoinGroup(ctx, invite, x, p)
	requireOK(t, err)
	defer g.Leave()
	_, err = JoinGroup(ctx, invite, p, x)
	if err != ErrGroup {
		t.Fatal(err)
	}
	wrong, err := JoinGroup(ctx, invite, r, y)
	requireOK(t, err)
	defer wrong.Leave()
	for _, text := range []string{"", strings.Repeat("a", MaxGroupText+1)} {
		_, err = g.Send(ctx, text)
		if err != ErrGroup {
			t.Fatal(err)
		}
	}
	out, err := g.Send(ctx, "private")
	requireOK(t, err)
	_, err = y.Receive(ctx, out[0].Packet)
	if err != ErrGroup {
		t.Fatal("wrong roster")
	}
	_, err = q.Receive(ctx, out[1].Packet)
	if err != ErrGroup {
		t.Fatal("no consent")
	}
	_, err = g.Send(ctx, "busy")
	if err != ErrPending {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = g.Send(canceled, "cancel")
	if err == nil {
		t.Fatal("ignored cancellation")
	}
	requireOK(t, x.node.SetContact(ctx, a, c, Blocked))
	_, err = g.Send(ctx, "removed")
	if err != ErrGroup {
		t.Fatal(err)
	}
	_, err = x.Retry(ctx, 0)
	if err != ErrSession {
		t.Fatal("remaining retry", err)
	}
	u.Close()
	var empty Group
	empty.Leave()
}

func TestMSG005Dispatch(t *testing.T) {
	x, y, a, _ := sessionPair(t)
	confirmPair(t, x, y)
	p, _, _ := thirdParty(t, x, a)
	g, err := JoinGroup(t.Context(), [32]byte{1}, x, p)
	requireOK(t, err)
	s := &session{group: g}
	var event ChatEvent
	data := append([]byte{groupPacket}, g.id[:]...)
	for _, v := range []byte{0, 255} {
		if s.groupText(append(data, v), &event) != ErrGroup {
			t.Fatal("invalid text")
		}
	}
	requireOK(t, s.groupText(append(data, 'x'), &event))
	if event.Text != "x" || event.Group != g {
		t.Fatal("group attribution")
	}
	copyOfGroup := *g
	_, err = copyOfGroup.Send(t.Context(), "alias")
	if err != ErrGroup {
		t.Fatal(err)
	}
	g.Leave()
	g.Leave()
}
