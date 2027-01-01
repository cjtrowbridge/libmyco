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
	var ids [3]string
	var keys [3][32]byte
	for i := range ids {
		rand.Read(keys[i][:])
		n := open(i)
		id, err := n.CreateToxIdentity(ctx, keys[i][:])
		check(err)
		ids[i] = id
		check(n.Close())
	}
	a, b, v := ids[0], ids[1], ids[2]
	load := func(i int) *myco.Node {
		n := open(i)
		check(n.LoadToxIdentity(ctx, ids[i], keys[i][:]))
		return n
	}
	deadline := time.Now().Add(time.Hour)
	recipient, sender, store := load(1), load(0), load(2)
	defer store.Close()
	check(recipient.SetContact(ctx, b, a, myco.Approved))
	check(recipient.SetContact(ctx, b, v, myco.Approved))
	check(sender.SetContact(ctx, a, v, myco.Approved))
	check(store.SetContact(ctx, v, a, myco.Approved))
	check(store.SetContact(ctx, v, b, myco.Approved))
	issued, err := recipient.GrantMail(ctx, b, a, deadline)
	check(err)
	dht, err := recipient.ToxDHTKey(ctx, b)
	check(err)
	refused, err := sender.OpenToxSession(ctx, a, b, dht, false)
	if err != myco.ErrContact || refused != nil {
		panic("unapproved grant sender")
	}
	check(sender.SetContact(ctx, a, b, myco.Approved))
	grant := provision(ctx, recipient, sender, b, a, "file-grant", issued)
	clear(issued[:])
	defer clear(grant[:])
	check(recipient.Close())

	const message = "synthetic delayed message"
	packet, err := sender.SealMail(ctx, a, b, grant, message)
	check(err)
	deposit := relayExchange(ctx, sender, store, a, v, "file-deposit", packet)
	check(store.HoldMail(ctx, deposit.Data, deadline))
	clear(deposit.Data)
	check(sender.Close())
	held, err := store.HeldMail(ctx, false)
	check(err)
	if bytes.Contains(held, grant[:]) || bytes.Contains(held, []byte(message)) || myco.MailAccepted(grant, packet, held) {
		panic("storage exposure or false receipt")
	}
	var reply []byte
	for _, expected := range []string{message, ""} {
		recipient = load(1)
		pickup := relayExchange(ctx, store, recipient, v, b, "file-pickup", held)
		pickup.Data[0] ^= 1
		text, receipt, err := recipient.ReceiveMail(ctx, b, a, pickup.Data)
		if err != myco.ErrMail || text != "" || receipt != nil {
			panic("altered deposit")
		}
		pickup.Data[0] ^= 1
		text, receipt, err = recipient.ReceiveMail(ctx, b, a, pickup.Data)
		check(err)
		if text != expected {
			panic("delayed delivery")
		}
		// Lose the first reply. The volunteer host keeps only the retry
		// receipt in memory until the sender returns.
		if expected == "" {
			reply = relayExchange(ctx, recipient, store, b, v, "file-receipt", receipt).Data
		}
		check(recipient.Close())
	}
	sender = load(0)
	returned := relayExchange(ctx, store, sender, v, a, "file-receipt", reply)
	check(sender.Close())
	if !myco.MailAccepted(grant, packet, returned.Data) {
		panic("receipt lost")
	}
	returned.Data[0] ^= 1
	if myco.MailAccepted(grant, packet, returned.Data) {
		panic("damaged receipt")
	}
	_, err = store.HeldMail(ctx, true)
	check(err)
	_, err = store.HeldMail(ctx, false)
	if err != myco.ErrMail {
		panic("withdrawn mail")
	}
}
