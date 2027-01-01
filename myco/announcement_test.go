// Build an independent Tox onion response with a disposable sender key.
// The recorded IPv4 and IPv6 entries must never become connection targets.
package myco

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
)

func routePacket(sender, recipient, dataKey, route [32]byte, seq uint64, hints []byte, damage string) []byte {
	var nonce [24]byte
	rand.Read(nonce[:])
	body := binary.BigEndian.AppendUint64([]byte{156}, seq)
	body = append(body, route[:]...)
	body = append(body, hints...)
	if damage == "type" {
		body[0]++
	}
	id := public(sender)
	raw := box.Seal(id[:], body, &nonce, &recipient, &sender)
	if damage == "inner" {
		raw[32] ^= 1
	}
	pub, temp, err := box.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	header := append([]byte{134}, nonce[:]...)
	header = append(header, pub[:]...)
	return box.Seal(header, raw, &nonce, &dataKey, temp)
}

func testHint(family byte, size int) []byte {
	raw := make([]byte, size)
	raw[0] = family
	if family == 2 || family == 130 {
		copy(raw[1:], []byte{192, 0, 2, 1})
	} else {
		copy(raw[1:], []byte{0x20, 1, 0x0d, 0xb8})
	}
	binary.BigEndian.PutUint16(raw[size-34:], 33445)
	key := public([32]byte(randomKey()))
	copy(raw[size-32:], key[:])
	return raw
}

func TestINT002AnnouncedRoute(t *testing.T) {
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	a, err := n.CreateToxIdentity(ctx, randomKey())
	requireOK(t, err)
	id, err := toxKey(a)
	requireOK(t, err)
	sender := [32]byte(randomKey())
	b := toxAddress(public(sender), [4]byte{})
	_, err = n.announcementKey(ctx, a, b)
	if err != ErrContact {
		t.Fatal("unapproved announcement")
	}
	requireOK(t, n.SetContact(ctx, a, b, Approved))
	key, err := n.announcementKey(ctx, a, b)
	requireOK(t, err)
	local, err := n.ToxDHTKey(ctx, a)
	requireOK(t, err)
	route := public([32]byte(randomKey()))
	hint := testHint(130, 39)
	packet := func(seq uint64) []byte {
		return routePacket(sender, id, key, route, seq, hint, "")
	}
	reject := func(raw []byte) {
		t.Helper()
		result, err := n.announcedRoute(ctx, a, b, raw)
		if err == nil || result != [32]byte{} {
			t.Fatal("invalid route released")
		}
	}
	first := packet(255)
	for i := range len(first) {
		reject(first[:i])
	}
	for _, i := range []int{0, 1, 25, 57, len(first) - 1} {
		first[i] ^= 1
		reject(first)
		first[i] ^= 1
	}
	invalidTemp := packet(256)
	clear(invalidTemp[25:57])
	reject(invalidTemp)
	invalidTemp[56] = 128
	reject(invalidTemp)
	for _, wrong := range [][32]byte{{}, id, public(sender), local} {
		reject(routePacket(sender, id, key, wrong, 256, hint, ""))
	}
	for _, damage := range []string{"inner", "type"} {
		reject(routePacket(sender, id, key, route, 256, hint, damage))
	}
	reject(routePacket([32]byte(randomKey()), id, key, route, 256, hint, ""))
	for _, bad := range [][]byte{testHint(3, 39), testHint(10, 50), testHint(2, 40), make([]byte, 205)} {
		reject(routePacket(sender, id, key, route, 256, bad, ""))
	}
	five := append([]byte{}, hint...)
	for range 4 {
		five = append(five, hint...)
	}
	reject(routePacket(sender, id, key, route, 256, five, ""))
	reject(packet(0))
	got, err := n.announcedRoute(ctx, a, b, first)
	if err != nil || got != route {
		t.Fatal("valid route", err)
	}
	reject(first)
	reject(packet(254))
	again, err := n.announcementKey(ctx, a, b)
	if err != nil || again != key {
		t.Fatal("premature reset")
	}
	var all []byte
	for _, family := range []byte{10, 138, 10, 138} {
		all = append(all, testHint(family, 51)...)
	}
	_, err = n.announcedRoute(ctx, a, b, routePacket(sender, id, key, route, 256, all, ""))
	requireOK(t, err)
	next := packet(257)
	n.chats[id].announce.until = time.Now()
	reject(next)
	_, err = n.announcementKey(ctx, a, b)
	requireOK(t, err)
	reject(next)
	requireOK(t, n.SetContact(ctx, a, b, Blocked))
	reject(next)
	requireOK(t, n.SetContact(ctx, a, b, Unknown))
	requireOK(t, n.SetContact(ctx, a, b, Approved))
	reject(next)
	_, err = n.announcementKey(ctx, a, b)
	requireOK(t, err)
	requireOK(t, n.SetSuspended(ctx, true))
	requireOK(t, n.SetSuspended(ctx, false))
	if n.chats[id].announce.secret != [32]byte{} {
		t.Fatal("suspended key retained")
	}
}

func verifyAnnouncement(t *testing.T, ctx context.Context, one, two *Node, a, b string, counter uint64) [32]byte {
	t.Helper()
	current, err := one.ToxDHTKey(ctx, a)
	requireOK(t, err)
	dst, err := two.announcementKey(ctx, b, a)
	requireOK(t, err)
	from, err := toxKey(a)
	requireOK(t, err)
	to, err := toxKey(b)
	requireOK(t, err)
	raw := routePacket(one.chats[from].secret, to, dst, current, counter, testHint(2, 39), "")
	got, err := two.announcedRoute(ctx, b, a, raw)
	requireOK(t, err)
	return got
}
