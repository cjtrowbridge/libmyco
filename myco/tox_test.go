// Check an independent Tox ID fixture and local approval across restart.
// Use disposable keys. Never log contact lists or persistent identifiers.
package myco

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestINT002ToxAddress(t *testing.T) {
	var pub [32]byte
	for i := range pub {
		pub[i] = byte(i)
	}
	const want = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1FD2CABCD16E1B"
	if toxAddress(pub, [4]byte{210, 202, 188, 209}) != want {
		t.Fatal("checksum")
	}
	key, err := toxKey(strings.ToLower(want))
	if err != nil || key != pub {
		t.Fatal("binary public key")
	}
	high := [32]byte(bytes.Repeat([]byte{255}, 32))
	high[31] = 127
	for _, invalid := range []string{"", "wrong", want[:75] + "A", toxAddress(high, [4]byte{}), toxAddress([32]byte{31: 128}, [4]byte{})} {
		_, err = toxKey(invalid)
		if err != ErrContact {
			t.Fatal("invalid key")
		}
	}
}

func TestMSG001Consent(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	n := testNode(t, root)
	secret := randomKey()
	a, err := n.CreateToxIdentity(ctx, secret)
	requireOK(t, err)
	b, err := n.CreateToxIdentity(ctx, randomKey())
	requireOK(t, err)
	id, _ := toxKey(a)
	peer, _ := toxKey(b)
	changed := toxAddress(peer, [4]byte{3})
	check := func(other string, want ContactState) {
		t.Helper()
		got, err := n.Contact(ctx, a, other)
		if err != nil || got != want {
			t.Fatal("policy", err)
		}
	}
	check(b, Unknown)
	if n.SetContact(ctx, a, a, Approved) != ErrContact || n.SetContact(ctx, a, b, 3) != ErrContact || n.SetContact(ctx, a, toxAddress([32]byte{1}, [4]byte{}), Approved) != ErrContact {
		t.Fatal("invalid contact")
	}
	requireOK(t, n.SetContact(ctx, a, b, Approved))
	requireOK(t, n.SetContact(ctx, a, b, Approved))
	check(changed, Approved)
	check(toxAddress([32]byte{8}, [4]byte{}), Unknown)
	state, err := n.Contact(ctx, b, a)
	if err != nil || state != Unknown {
		t.Fatal("implicit reciprocal approval")
	}
	requireOK(t, n.SetContact(ctx, a, b, Blocked))
	file := filepath.Join(root, chatFile(id))
	data, err := os.ReadFile(file)
	requireOK(t, err)
	c := n.chats[id]
	if bytes.Contains(data, peer[:]) || bytes.Contains(data, c.secret[:]) || bytes.Contains(data, secret) {
		t.Fatal("plaintext disclosure")
	}
	requireOK(t, n.Close())
	if c.secret != [32]byte{} || c.local != [32]byte{} || len(c.contacts) != 0 {
		t.Fatal("not cleared")
	}
	n = testNode(t, root)
	_, err = n.Contact(ctx, a, b)
	if err != ErrLocked {
		t.Fatal("implicit load")
	}
	if n.LoadToxIdentity(ctx, a, randomKey()) != ErrCredentials {
		t.Fatal("wrong key")
	}
	requireOK(t, n.LoadToxIdentity(ctx, a, secret))
	check(changed, Blocked)
	if n.SetContact(ctx, a, changed, Approved) != ErrContact {
		t.Fatal("implicit unblock")
	}
	requireOK(t, n.SetContact(ctx, a, b, Unknown))
	requireOK(t, n.SetContact(ctx, a, b, Approved))
	child, cancel := context.WithCancel(ctx)
	err = n.SetContact(cancelAfterCheck{child, cancel}, a, b, Blocked)
	if err != context.Canceled {
		t.Fatal(err)
	}
	_, err = n.Contact(ctx, a, b)
	if err != ErrLocked {
		t.Fatal("ambiguous policy left active")
	}
	requireOK(t, n.LoadToxIdentity(ctx, a, secret))
	check(b, Approved)
	requireOK(t, n.LockToxIdentity(a))
	if n.LockToxIdentity("") != ErrContact || n.SetContact(ctx, "", b, Approved) != ErrContact {
		t.Fatal("invalid identity")
	}
}

func TestSEC001ChatState(t *testing.T) {
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	childCreate, stopCreate := context.WithCancel(ctx)
	_, err := n.CreateToxIdentity(cancelAfterCheck{childCreate, stopCreate}, randomKey())
	if err != context.Canceled || len(n.chats) != 0 {
		t.Fatal("partial activation")
	}
	local := randomKey()
	a, err := n.CreateToxIdentity(ctx, local)
	requireOK(t, err)
	id, _ := toxKey(a)
	c := n.chats[id]
	for i := range maxContacts {
		c.contacts[[32]byte{byte(i), 3}] = Blocked
	}
	if n.SetContact(ctx, a, toxAddress([32]byte{5, 6}, [4]byte{}), Blocked) != ErrBudget {
		t.Fatal("capacity")
	}
	clear(c.contacts)
	name := chatFile(id)
	file := filepath.Join(n.path(), name)
	child, cancel := context.WithCancel(ctx)
	if n.LoadToxIdentity(cancelAfterCheck{child, cancel}, a, local) != context.Canceled {
		t.Fatal("late cancellation")
	}
	if n.LoadToxIdentity(ctx, a, nil) != ErrCredentials || n.LoadToxIdentity(ctx, "", local) != ErrContact {
		t.Fatal("bad input")
	}
	_, err = n.CreateToxIdentity(ctx, nil)
	if err != ErrCredentials {
		t.Fatal("unprotected")
	}
	aead, _ := protection(local)
	invalid := append(bytes.Clone(c.secret[:]), c.nospam[:]...)
	invalid = append(invalid, make([]byte, 33)...)
	for _, raw := range [][]byte{nil, make([]byte, chatSize+100), aead.Seal(nil, nil, nil, []byte(name)), aead.Seal(nil, nil, make([]byte, 36), []byte(name)), aead.Seal(nil, nil, invalid, []byte(name))} {
		requireOK(t, os.WriteFile(file, raw, 0600))
		if n.LoadToxIdentity(ctx, a, local) != ErrCredentials {
			t.Fatal("invalid state")
		}
	}
	requireOK(t, os.Remove(file))
	if !os.IsNotExist(n.LoadToxIdentity(ctx, a, local)) {
		t.Fatal("missing state")
	}
	requireOK(t, n.Close())
	_, err = n.CreateToxIdentity(ctx, local)
	if err != ErrClosed || n.LoadToxIdentity(ctx, a, local) != ErrClosed || n.SetContact(ctx, a, a, Approved) != ErrClosed {
		t.Fatal("closed")
	}
}
