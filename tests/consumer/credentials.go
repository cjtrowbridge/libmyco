// Exercise offline identity through the same package an application imports.
// Use synthetic secrets and disposable directories, never the user's profile.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"time"

	"github.com/cjtrowbridge/libmyco/myco"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func credentials() {
	ctx := context.Background()
	root, err := os.MkdirTemp("", "libmyco-")
	check(err)
	defer os.RemoveAll(root)
	cfg := myco.Config{DataDir: root}
	n, err := myco.Open(ctx, cfg)
	check(err)
	ids, err := n.Accounts()
	check(err)
	if len(ids) != 0 {
		panic("implicit account")
	}
	local := make([]byte, 32)
	recovery := make([]byte, 32)
	rand.Read(local)
	rand.Read(recovery)
	first, err := n.GenerateCredentials(ctx, local)
	check(err)
	second, err := n.GenerateCredentials(ctx, local)
	check(err)
	device, err := n.CreateIPFSIdentity(ctx, local)
	check(err)
	if device == first.Name() || device == second.Name() {
		panic("peer key reused")
	}
	address, err := n.CreateOnionIdentity(ctx, local)
	check(err)
	if len(address) != 62 {
		panic("unexpected v3 address length")
	}
	public := make([]byte, 32)
	rand.Read(public)
	hint := myco.Introduction{Protocol: "tox", Onion: address, Port: 33445, Identity: strings.ToUpper(hex.EncodeToString(public)), Expires: time.Now().Unix() + 600}
	if n.SetPublicIntroductions(ctx, []myco.Introduction{hint, hint}) != myco.ErrIntroduction {
		panic("duplicate introduction")
	}
	check(n.SetPublicIntroductions(ctx, []myco.Introduction{hint}))
	doc, err := n.PublicDocument(ctx, "GET", "/peers")
	check(err)
	hints, err := myco.ParseIntroductions(doc.Body)
	check(err)
	if len(hints) != 1 || hints[0] != hint {
		panic("public bootstrap list")
	}
	check(n.SetPublicIntroductions(ctx, nil))
	doc, err = n.PublicDocument(ctx, "GET", "/peers")
	check(err)
	hints, err = myco.ParseIntroductions(doc.Body)
	check(err)
	if len(hints) != 0 {
		panic("bootstrap withdrawal")
	}
	check(n.Close())
	n, err = myco.Open(ctx, cfg)
	check(err)
	ids, err = n.Accounts()
	check(err)
	if len(ids) != 2 || first == second {
		panic("account isolation")
	}
	if n.LoadAccount(ctx, first, recovery) == nil {
		panic("wrong key accepted")
	}
	peer, err := n.IPFSPeerID(ctx, local)
	check(err)
	if peer != device {
		panic("peer changed")
	}
	again, err := n.OnionAddress(ctx, local)
	check(err)
	if again != address {
		panic("onion identity changed at restart")
	}
	check(n.LoadAccount(ctx, first, local))
	bundle, err := n.ExportCredentials(first, recovery)
	check(err)
	check(n.LockAccount(first))
	_, err = n.ExportCredentials(first, recovery)
	if err == nil {
		panic("locked export")
	}
	check(n.LoadAccount(ctx, second, local))
	check(n.Close())
	target, err := os.MkdirTemp("", "libmyco-restore-")
	check(err)
	defer os.RemoveAll(target)
	restored, err := myco.Open(ctx, myco.Config{DataDir: target})
	check(err)
	defer restored.Close()
	rand.Read(local)
	other, err := restored.CreateIPFSIdentity(ctx, local)
	check(err)
	_, err = restored.ImportCredentials(ctx, bundle, local, local)
	if err == nil {
		panic("wrong recovery key accepted")
	}
	bundle[0] ^= 1
	_, err = restored.ImportCredentials(ctx, bundle, recovery, local)
	if err == nil {
		panic("damaged backup accepted")
	}
	bundle[0] ^= 1
	id, err := restored.ImportCredentials(ctx, bundle, recovery, local)
	check(err)
	ids, err = restored.Accounts()
	check(err)
	if id != first || len(ids) != 1 || ids[0] != first {
		panic("unexpected restored identity")
	}
	peer, err = restored.IPFSPeerID(ctx, local)
	check(err)
	if peer != other || peer == device {
		panic("restored peer changed")
	}
	_, err = restored.OnionAddress(ctx, local)
	if !os.IsNotExist(err) {
		panic("account recovery carried or created an onion identity")
	}
	check(restored.Close())
	reopened, err := myco.Open(ctx, myco.Config{DataDir: target})
	check(err)
	defer reopened.Close()
	check(reopened.LoadAccount(ctx, first, local))
	if reopened.LoadAccount(ctx, second, local) == nil {
		panic("missing account loaded")
	}
	check(reopened.Close())
}
