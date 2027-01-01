// Exercise lookup bounds and signed conflicts on a synthetic referral graph.
// Keep unknown identities and private contact lists outside native routing.
package myco

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func intro(i byte) Introduction {
	return Introduction{"ipfs", onionAddress([32]byte{99, i}), 4001, AccountID{i}.Name(), time.Now().Unix() + 600}
}

func TestDSC004Referrals(t *testing.T) {
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	one := intro(1)
	wrong := one
	wrong.Port++
	if n.SetRoutingPeers(ctx, []Introduction{one, one}) != ErrIntroduction || n.SetRoutingPeers(ctx, []Introduction{wrong}) != ErrIntroduction {
		t.Fatal("bad approval")
	}
	req, _ := ValueRequest(one.Identity)
	_, err := n.RoutingReply(ctx, framed(route(valueQuery, []byte{1})))
	if err != ErrRouting {
		t.Fatal("invalid key")
	}
	var seeds []Introduction
	for i := range 32 {
		seeds = append(seeds, intro(byte(i+2)))
	}
	requireOK(t, n.SetRoutingPeers(ctx, seeds))
	raw, err := n.RoutingReply(ctx, req)
	requireOK(t, err)
	hints, err := n.PublicDocument(ctx, "GET", "/peers")
	requireOK(t, err)
	if bytes.Contains(hints.Body, []byte(seeds[0].Onion)) {
		t.Fatal("implicit HTTP listing")
	}
	l, err := StartLookup(one.Identity, []Introduction{one, one, wrong})
	requireOK(t, err)
	step, err := l.Next(ctx, Provider{}, nil)
	requireOK(t, err)
	if len(l.peers) != 1 || !bytes.Equal(step.Request, req) {
		t.Fatal("seeds")
	}
	step.Request[0] ^= 1
	_, err = l.Next(ctx, Provider{}, raw)
	if err != ErrRouting {
		t.Fatal("wrong endpoint")
	}
	for i := range 20 {
		step, err = l.Next(ctx, step.Peer, raw)
		if i < 19 {
			requireOK(t, err)
		}
	}
	if err != ErrUnavailable || l.queries != 20 || len(l.peers) != 21 {
		t.Fatal("unbounded", err)
	}
	for i := range 80 {
		p := intro(byte(i + 50))
		l.add(Provider{p.Identity, p.Onion}, p.Expires)
	}
	if len(l.peers) != 64 {
		t.Fatal("candidate budget")
	}
	closest([]candidate{{}, {}}, nil)
	for i := range n.routes {
		n.routes[i].expires = 1
	}
	_, err = n.RoutingReply(ctx, req)
	if err != ErrUnavailable {
		t.Fatal("expired routes")
	}
	requireOK(t, n.Close())
	if n.SetRoutingPeers(ctx, nil) != ErrClosed {
		t.Fatal("closed")
	}
}

func TestDSC002SearchFailure(t *testing.T) {
	ctx := t.Context()
	one := intro(1)
	_, err := StartLookup("", nil)
	if err != ErrRouting {
		t.Fatal(err)
	}
	_, err = StartLookup(one.Identity, nil)
	if err != ErrUnavailable {
		t.Fatal(err)
	}
	l, _ := StartLookup(one.Identity, []Introduction{one})
	l.deadline = time.Now()
	_, err = l.Next(ctx, Provider{}, nil)
	if err != ErrExpired {
		t.Fatal(err)
	}
	l, _ = StartLookup(one.Identity, []Introduction{one})
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = l.Next(canceled, Provider{}, nil)
	if err != context.Canceled {
		t.Fatal(err)
	}
	for _, suffix := range [][]byte{{66, 0}, {26, 0}, {}} {
		l, _ = StartLookup(one.Identity, []Introduction{one})
		s, err := l.Next(ctx, Provider{}, nil)
		requireOK(t, err)
		malformed := framed(append(unframe(s.Request), suffix...))
		_, err = l.Next(ctx, s.Peer, malformed)
		if err != ErrUnavailable || len(l.peers) != 1 {
			t.Fatal("bad response")
		}
	}
}

func TestPUB002Search(t *testing.T) {
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	id, err := n.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	name := id.Name()
	k, _ := valueKey(name)
	root := blockID(directoryCodec, []byte("root"))
	answer := func(cid string, version uint64) []byte {
		record := Record{name, cid, version, time.Now().Add(time.Hour)}
		return valueAnswer(k, record.sign(n.active[id].key))
	}
	start := func() (*Lookup, LookupStep) {
		l, err := StartLookup(name, []Introduction{intro(1), intro(2)})
		requireOK(t, err)
		s, err := l.Next(ctx, Provider{}, nil)
		requireOK(t, err)
		return l, s
	}
	l, s := start()
	s, err = l.Next(ctx, s.Peer, answer(root, 2))
	requireOK(t, err)
	_, err = l.Next(ctx, s.Peer, answer(blockID(directoryCodec, nil), 2))
	if err != ErrConflict {
		t.Fatal("signed conflict")
	}
	l, s = start()
	s, err = l.Next(ctx, s.Peer, answer(helloCID, 1))
	requireOK(t, err)
	_, err = l.Next(ctx, s.Peer, nil)
	if err != ErrRouting {
		t.Fatal("raw root")
	}
	for _, mode := range []string{"valid", "missing", "expired", "conflict"} {
		l, s = start()
		s, err = l.Next(ctx, s.Peer, answer(root, 4))
		requireOK(t, err)
		s, err = l.Next(ctx, s.Peer, answer(root, 3))
		requireOK(t, err)
		key, _ := rootKey(root)
		provider := func(i byte) []byte {
			return framed(protoBytes(route(providerQuery, key), 74, providerPeer(AccountID{5}, intro(i).Onion)))
		}
		first, second := provider(5), provider(5)
		switch mode {
		case "expired":
			l.result.Record.Expires = time.Now()
		case "missing":
			first, second = framed(protoBytes(route(providerQuery, key), 74, []byte{1})), s.Request
		case "conflict":
			second = provider(6)
		}
		s, err = l.Next(ctx, s.Peer, first)
		requireOK(t, err)
		s, err = l.Next(ctx, s.Peer, second)
		if mode == "valid" {
			if err != nil || len(s.Providers) != 1 || s.Record.Sequence != 4 || s.Request != nil {
				t.Fatal("result", err)
			}
		} else if err != map[string]error{"missing": ErrUnavailable, "expired": ErrExpired, "conflict": ErrConflict}[mode] {
			t.Fatal(mode, err)
		}
	}
}

// Independently ordered with Python hashlib over binary identity multihashes.
func TestDSC002Distance(t *testing.T) {
	seeds := []Introduction{intro(1), intro(2), intro(3), intro(4), intro(5), intro(6)}
	l, err := StartLookup(intro(10).Identity, seeds)
	requireOK(t, err)
	var last Provider
	for _, i := range []byte{3, 5, 6, 2, 1, 4} {
		s, err := l.Next(t.Context(), last, nil)
		requireOK(t, err)
		if s.Peer.PeerID != intro(i).Identity {
			t.Fatal("distance", i)
		}
		last = s.Peer
	}
}
