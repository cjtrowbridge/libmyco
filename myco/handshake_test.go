// Compare a Tox cookie request against independently generated PyNaCl bytes.
// Exercise two distinct node stores with no carrier or implicit discovery.
package myco

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"
	"time"
)

func TestINT002CookieVector(t *testing.T) {
	var x, y, owner [32]byte
	var n [24]byte
	var echo [8]byte
	for i := range x {
		x[i] = byte(i)
		y[i] = byte(i + 32)
		owner[i] = byte(i + 96)
	}
	copy(n[:], x[:])
	copy(echo[:], x[:])
	const expected = "188f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f000102030405060708090a0b0c0d0e0f1011121314151617b12fcba5d86b0a68329356709c5141ba03b3dd53181d2ec8291adc9a48c799f97dc7f20e35dcf6da05e052c4be81e6bbf49536a5aa63262761627b460633cc0d0ee759d983851fa7f490463071505e85be73d81c7214dbb3"
	if hex.EncodeToString(cookieRequest(owner, public(y), x, echo, n)) != expected {
		t.Fatal("cookie mismatch")
	}
}

func sessionPair(t *testing.T) (*ToxSession, *ToxSession, string, string) {
	t.Helper()
	ctx := t.Context()
	one, two := testNode(t, t.TempDir()), testNode(t, t.TempDir())
	a, err := one.CreateToxIdentity(ctx, randomKey())
	requireOK(t, err)
	b, err := two.CreateToxIdentity(ctx, randomKey())
	requireOK(t, err)
	x, err := one.ToxDHTKey(ctx, a)
	requireOK(t, err)
	y, err := two.ToxDHTKey(ctx, b)
	requireOK(t, err)
	requireOK(t, one.SetContact(ctx, a, b, Approved))
	requireOK(t, two.SetContact(ctx, b, a, Approved))
	left, err := one.OpenToxSession(ctx, a, b, y, true)
	requireOK(t, err)
	right, err := two.OpenToxSession(ctx, b, a, x, false)
	requireOK(t, err)
	return left, right, a, b
}

func exchange(t *testing.T, x, y *ToxSession) {
	t.Helper()
	ctx := t.Context()
	raw, err := x.Handshake(ctx, nil)
	requireOK(t, err)
	for i, h := range []*ToxSession{y, x, y, x} {
		if len(raw) != []int{145, 161, 385, 385}[i] {
			t.Fatal("packet length")
		}
		raw, err = h.Handshake(ctx, raw)
		requireOK(t, err)
	}
	if raw != nil {
		t.Fatal("unexpected extra packet")
	}
}

func TestMSG001Handshake(t *testing.T) {
	x, y, a, b := sessionPair(t)
	ctx := t.Context()
	_, err := x.Handshake(ctx, []byte("invalid"))
	if err != ErrSession {
		t.Fatal(err)
	}
	packet, err := x.Handshake(ctx, nil)
	requireOK(t, err)
	for _, h := range []*ToxSession{y, x, y, x} {
		for _, i := range []int{0, 1, len(packet) / 2, len(packet) - 1} {
			bad := bytes.Clone(packet)
			bad[i] ^= 1
			_, err = h.Handshake(ctx, bad)
			if err != ErrSession {
				t.Fatal("accepted tamper")
			}
		}
		good := packet
		packet, err = h.Handshake(ctx, good)
		requireOK(t, err)
		_, err = h.Handshake(ctx, good)
		if err != ErrSession {
			t.Fatal("accepted replay")
		}
	}
	_, s, err := x.active(ctx)
	requireOK(t, err)
	_, r, err := y.active(ctx)
	requireOK(t, err)
	if s.shared != r.shared || s.shared == [32]byte{} || s.send != r.receive || s.receive != r.send || s.temporary != [32]byte{} {
		t.Fatal("incorrect session keys")
	}
	requireOK(t, x.node.SetContact(ctx, a, b, Blocked))
	if s.shared != [32]byte{} {
		t.Fatal("retained session")
	}
	_, err = x.Handshake(ctx, nil)
	if err != ErrContact {
		t.Fatal("blocked")
	}
	requireOK(t, y.node.LockToxIdentity(b))
	if r.shared != [32]byte{} {
		t.Fatal("retained locked key")
	}
}

func TestSEC001SessionLimits(t *testing.T) {
	x, y, a, b := sessionPair(t)
	n := x.node
	ctx := t.Context()
	dht, err := y.node.ToxDHTKey(ctx, b)
	requireOK(t, err)
	_, err = n.OpenToxSession(ctx, a, b, dht, true)
	if err != ErrSession {
		t.Fatal("duplicate session")
	}
	_, s, err := x.active(ctx)
	requireOK(t, err)
	s.expires = time.Now()
	session2, err := n.OpenToxSession(ctx, a, b, dht, true)
	requireOK(t, err)
	requireOK(t, x.Close())
	_, err = x.Handshake(ctx, nil)
	if err != ErrSession {
		t.Fatal("stale handle")
	}
	_, s, err = session2.active(ctx)
	requireOK(t, err)
	s.expires = time.Now()
	_, err = session2.Handshake(ctx, nil)
	if err != ErrSession {
		t.Fatal("expired")
	}
	requireOK(t, y.Close())
	child, cancel := context.WithCancel(ctx)
	cancel()
	_, err = n.ToxDHTKey(child, a)
	if err != context.Canceled {
		t.Fatal(err)
	}
	_, err = n.ToxDHTKey(ctx, "")
	if err != ErrContact {
		t.Fatal(err)
	}
	_, err = n.ToxDHTKey(ctx, b)
	if err != ErrLocked {
		t.Fatal(err)
	}
	_, err = n.OpenToxSession(ctx, a, b, [32]byte{1}, true)
	if err != ErrSession {
		t.Fatal(err)
	}
	requireOK(t, n.SetContact(ctx, a, b, Unknown))
	_, err = n.OpenToxSession(ctx, a, b, dht, true)
	if err != ErrContact {
		t.Fatal(err)
	}
	_, err = n.OpenToxSession(ctx, b, a, dht, true)
	if err != ErrLocked {
		t.Fatal(err)
	}
	_, err = x.Handshake(child, nil)
	if err != context.Canceled {
		t.Fatal(err)
	}
}

func TestMSG001BoundCookie(t *testing.T) {
	x, y, _, _ := sessionPair(t)
	ctx := t.Context()
	a, err := x.Handshake(ctx, nil)
	requireOK(t, err)
	b, err := y.Handshake(ctx, a)
	requireOK(t, err)
	packet, err := x.Handshake(ctx, b)
	requireOK(t, err)
	c, s, err := y.active(ctx)
	requireOK(t, err)
	_, err = s.accept(c, packet, time.Now().Add(time.Minute))
	if err != ErrSession {
		t.Fatal("expired cookie")
	}
	left, other, err := x.active(ctx)
	requireOK(t, err)
	other.temporary = s.temporary
	collision := other.hello(left, packet[1:113], time.Now())
	_, err = y.Handshake(ctx, collision)
	if err != ErrSession {
		t.Fatal("reflected ephemeral")
	}
}
