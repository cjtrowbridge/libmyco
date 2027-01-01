// Validate independent Tox contact policy through the public package.
// No public profile, device endpoint or transport is required.
package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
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
	remote, err := os.MkdirTemp("", "myco-peer-")
	check(err)
	defer os.RemoveAll(remote)
	other, err := myco.Open(ctx, myco.Config{DataDir: remote})
	check(err)
	defer other.Close()
	b, err := other.CreateToxIdentity(ctx, kb)
	check(err)
	check(node.SetContact(ctx, a, b, myco.Approved))
	check(other.SetContact(ctx, b, a, myco.Approved))
	_, err = node.ToxDHTKey(ctx, a)
	check(err)
	dht, err := other.ToxDHTKey(ctx, b)
	check(err)
	trial, err := node.OpenToxSession(ctx, a, b, dht, true)
	check(err)
	relay, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(err)
	first, err := trial.StartRelay(ctx, [32]byte(relay.PublicKey().Bytes()), "relay trial")
	check(err)
	_, err = trial.RelayStep(ctx, first)
	if err != myco.ErrSession || len(first) != 128 {
		panic("relay reflected its handshake")
	}
	for _, mode := range []string{"damage", "text", "file-damage", "file-decline", "file-stop", "file-accept", "file-voice", "file-video"} {
		relayExchange(ctx, node, other, a, b, mode, nil)
	}
	x, y := connectChat(ctx, node, other, a, b)
	deliver(ctx, x, y)
	_, err = x.OfferFile(ctx, "../escape", nil)
	if err != myco.ErrTransfer {
		panic("unsafe file offer")
	}
	for _, mode := range []string{"decline", "cancel", "complete"} {
		privateFile(ctx, x, y, "test.bin", bytes.Repeat([]byte("test"), 900), mode)
	}
	playback := recordings(ctx, x, y)
	check(node.SetContact(ctx, a, b, myco.Blocked))
	_, err = x.Handshake(ctx, nil)
	if err != myco.ErrContact {
		panic("revoked session active")
	}
	check(x.Close())
	check(y.Close())
	playback()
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
	for _, pair := range [][2]*myco.ToxSession{{x, y}, {y, x}} {
		proof, err := pair[0].Confirm(ctx)
		check(err)
		_, err = pair[1].Receive(ctx, proof)
		check(err)
	}
	return x, y
}

func deliver(ctx context.Context, x, y *myco.ToxSession) {
	const text = "Synthetic private delivery with dropped acknowledgment"
	sent, err := x.SendText(ctx, text)
	check(err)
	if bytes.Contains(sent.Packet, []byte(text)) {
		panic("plaintext payload")
	}
	first, err := y.Receive(ctx, sent.Packet)
	check(err)
	state, err := x.Delivery(ctx, sent.Sequence)
	check(err)
	if first.Text != text || state != myco.Accepted {
		panic("unexpected delivery")
	}
	retry, err := x.Retry(ctx, sent.Sequence)
	check(err)
	repeated, err := y.Receive(ctx, retry.Packet)
	check(err)
	if repeated.Text != "" {
		panic("duplicate display")
	}
	_, err = x.Receive(ctx, repeated.Reply)
	check(err)
	state, err = x.Delivery(ctx, sent.Sequence)
	check(err)
	if state != myco.Acknowledged {
		panic("receipt missing")
	}
	_, err = x.SendOnline(ctx, true)
	if err != myco.ErrContact {
		panic("presence without consent")
	}
	check(x.AllowIndicators(ctx, true))
	check(y.AllowIndicators(ctx, true))
	online, err := x.SendOnline(ctx, true)
	check(err)
	sendPacket(ctx, x, y, online)
	signal, err := x.SendTyping(ctx, true)
	check(err)
	e, err := y.Receive(ctx, signal.Packet)
	check(err)
	_, err = x.Receive(ctx, e.Reply)
	check(err)
	p, err := y.Presence(ctx)
	check(err)
	if !p.Online || !p.Typing {
		panic("typing signal")
	}
	check(y.AllowIndicators(ctx, false))
	p, err = y.Presence(ctx)
	check(err)
	if p.Online || p.Typing {
		panic("indicators retained after withdrawal")
	}
}
