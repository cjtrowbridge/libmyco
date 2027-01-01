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
	check(node.SetContact(ctx, a, b, myco.Blocked))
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
