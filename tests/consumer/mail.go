// Test acceptance through a consenting third store and non-overlapping sessions.
// Grant provisioning is private. The volunteer never receives the secret.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"github.com/cjtrowbridge/libmyco/myco"
	"os"
	"time"
)

func delayed() {
	ctx := context.Background()
	var cfg [3]myco.Config
	for i := range cfg {
		root, err := os.MkdirTemp("", "delayed-")
		check(err)
		defer os.RemoveAll(root)
		cfg[i].DataDir = root
	}
	open := func(i int) *myco.Node {
		n, err := myco.Open(ctx, cfg[i])
		check(err)
		return n
	}
	var ids [2]string
	var keys [2][32]byte
	for i := range ids {
		rand.Read(keys[i][:])
		n := open(i)
		id, err := n.CreateToxIdentity(ctx, keys[i][:])
		check(err)
		ids[i] = id
		check(n.Close())
	}
	a, b := ids[0], ids[1]
	load := func(i int) *myco.Node {
		n := open(i)
		check(n.LoadToxIdentity(ctx, ids[i], keys[i][:]))
		return n
	}
	deadline := time.Now().Add(time.Hour)
	recipient := load(1)
	check(recipient.SetContact(ctx, b, a, myco.Approved))
	grant, err := recipient.GrantMail(ctx, b, a, deadline)
	check(err)
	check(recipient.Close())
	sender := load(0)
	check(sender.SetContact(ctx, a, b, myco.Approved))
	const message = "synthetic delayed message"
	packet, err := sender.SealMail(ctx, a, b, grant, message)
	check(err)
	store := open(2)
	defer store.Close()
	check(store.HoldMail(ctx, packet, deadline))
	check(sender.Close())
	held, err := store.HeldMail(ctx, false)
	check(err)
	if bytes.Contains(held, []byte(message)) || myco.MailAccepted(grant, packet, held) {
		panic("storage exposure or false receipt")
	}
	for _, expected := range []string{message, ""} {
		recipient = load(1)
		text, receipt, err := recipient.ReceiveMail(ctx, b, a, held)
		check(err)
		check(recipient.Close())
		if text != expected || !myco.MailAccepted(grant, packet, receipt) {
			panic("delayed delivery")
		}
	}
	_, err = store.HeldMail(ctx, true)
	check(err)
	_, err = store.HeldMail(ctx, false)
	if err != myco.ErrMail {
		panic("withdrawn mail")
	}
}
