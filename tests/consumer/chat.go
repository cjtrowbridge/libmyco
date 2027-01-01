// Validate independent Tox contact policy through the public package.
// No public profile, device endpoint or transport is required.
package main

import (
	"context"
	"crypto/rand"
	"os"

	"github.com/cjtrowbridge/libmyco/myco"
)

func contacts() {
	ctx := context.Background()
	root, err := os.MkdirTemp("", "myco-tox-")
	check(err)
	defer os.RemoveAll(root)
	cfg := myco.Config{DataDir: root}
	node, err := myco.Open(ctx, cfg)
	check(err)
	ka, kb := make([]byte, 32), make([]byte, 32)
	rand.Read(ka)
	rand.Read(kb)
	a, err := node.CreateToxIdentity(ctx, ka)
	check(err)
	b, err := node.CreateToxIdentity(ctx, kb)
	check(err)
	check(node.SetContact(ctx, a, b, myco.Approved))
	check(node.SetContact(ctx, b, a, myco.Approved))
	x, y := connectChat(ctx, node, node, a, b)
	check(node.SetContact(ctx, a, b, myco.Blocked))
	_, err = x.Handshake(ctx, nil)
	if err != myco.ErrContact {
		panic("revoked session active")
	}
	check(x.Close())
	check(y.Close())
	check(node.LockToxIdentity(a))
	check(node.Close())
	node, err = myco.Open(ctx, cfg)
	check(err)
	defer node.Close()
	check(node.LoadToxIdentity(ctx, a, ka))
	state, err := node.Contact(ctx, a, b)
	check(err)
	if state != myco.Blocked || node.SetContact(ctx, a, b, myco.Approved) != myco.ErrContact {
		panic("lost contact block")
	}
	accounts, err := node.Accounts()
	check(err)
	_, err = node.IPFSPeerID(ctx, ka)
	if !os.IsNotExist(err) || len(accounts) != 0 {
		panic("implicit IPFS or publisher")
	}
}

func connectChat(ctx context.Context, left, right *myco.Node, a, b string) (*myco.ToxSession, *myco.ToxSession) {
	first, err := left.ToxDHTKey(ctx, a)
	check(err)
	second, err := right.ToxDHTKey(ctx, b)
	check(err)
	x, err := left.OpenToxSession(ctx, a, b, second, true)
	check(err)
	y, err := right.OpenToxSession(ctx, b, a, first, false)
	check(err)
	var packet []byte
	for _, h := range []*myco.ToxSession{x, y, x, y, x} {
		packet, err = h.Handshake(ctx, packet)
		check(err)
	}
	if packet != nil {
		panic("unfinished handshake")
	}
	return x, y
}
