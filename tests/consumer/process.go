// Run the compiled public consumer in separate processes with distinct roots.
// Pipes carry bounded test fixtures only. No library socket or private import.
package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/cjtrowbridge/libmyco/myco"
)

type pipe struct {
	in  io.Reader
	out io.Writer
}

func (p pipe) send(raw []byte) {
	if len(raw) == 0 || len(raw) > 65535 {
		panic("fixture size")
	}
	check(binary.Write(p.out, binary.BigEndian, uint16(len(raw))))
	_, err := p.out.Write(raw)
	check(err)
}

func (p pipe) read() []byte {
	var size uint16
	check(binary.Read(p.in, binary.BigEndian, &size))
	if size == 0 {
		panic("empty fixture")
	}
	raw := make([]byte, size)
	_, err := io.ReadFull(p.in, raw)
	check(err)
	return raw
}

func worker(ctx context.Context, mode, root string, run func(pipe)) {
	self, err := os.Executable()
	check(err)
	cmd := exec.CommandContext(ctx, self, mode)
	cmd.Dir = root
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	check(err)
	defer input.Close()
	output, err := cmd.StdoutPipe()
	check(err)
	defer output.Close()
	check(cmd.Start())
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	run(pipe{output, input})
	check(input.Close())
	check(cmd.Wait())
}

func processChecks() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	writer, err := os.MkdirTemp("", "author-")
	check(err)
	defer os.RemoveAll(writer)
	reader, err := os.MkdirTemp("", "reader-")
	check(err)
	defer os.RemoveAll(reader)
	cfg := myco.Config{DataDir: reader}
	canceled, stop := context.WithCancel(ctx)
	stop()
	_, err = myco.Open(canceled, cfg)
	if err != context.Canceled {
		panic("ignored cancellation")
	}
	n, err := myco.Open(ctx, cfg)
	check(err)
	defer n.Close()
	key := make([]byte, 32)
	rand.Read(key)
	id, err := n.GenerateCredentials(ctx, key)
	check(err)
	var name string
	worker(ctx, "--test-author", writer, func(p pipe) {
		name = string(p.read())
		check(n.Follow(ctx, id, name))
		wake := n.WatchPublications()
		signed, rss := p.read(), p.read()
		rss[0] ^= 1
		_, err = n.ImportPublication(ctx, name, signed, rss)
		if err == nil {
			panic("accepted damaged RSS")
		}
		expectNotice(wake, false)
		rss[0] ^= 1
		imported := make(chan error, 1)
		go func() {
			_, err := n.ImportPublication(ctx, name, signed, rss)
			imported <- err
		}()
		select {
		case <-ctx.Done():
			panic("no publication wakeup")
		case <-wake:
		}
		snapshot, err := n.Resolve(ctx, name)
		check(err)
		check(<-imported)
		check(n.Pin(ctx, id, name, snapshot.Sequence))
		talk(ctx, n, p, false, id, key, name)
	})
	check(n.Close())
	worker(ctx, "--test-offline", reader, func(p pipe) {
		p.send(key)
		p.send([]byte(name))
	})
	n, err = myco.Open(ctx, cfg)
	check(err)
	defer n.Close()
	check(n.LoadAccount(ctx, id, key))
	claims, err := n.Claims(ctx, id)
	check(err)
	if len(claims) != 0 {
		panic("claims survived release")
	}
}

func child(mode string) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	p := pipe{os.Stdin, os.Stdout}
	n, err := myco.Open(ctx, myco.Config{DataDir: "."})
	check(err)
	defer n.Close()
	switch mode {
	case "--test-author":
		key := make([]byte, 32)
		rand.Read(key)
		id, err := n.GenerateCredentials(ctx, key)
		check(err)
		feed := myco.Feed{Title: "Offline", Description: "Recovery"}
		pub, err := n.Publish(ctx, id, feed, time.Now().Add(time.Hour))
		check(err)
		check(n.AllowSharing(ctx, id, pub.Name, pub.Sequence))
		shared, err := n.SharedPublication(ctx, pub.Name)
		check(err)
		p.send([]byte(shared.Name))
		p.send(shared.Signed)
		p.send(shared.RSS)
		talk(ctx, n, p, true, id, key, shared.Name)
	case "--test-offline":
		key, name := p.read(), string(p.read())
		ids, err := n.Accounts()
		check(err)
		if len(ids) != 1 {
			panic("reader identity")
		}
		id := ids[0]
		check(n.LoadAccount(ctx, id, key))
		pub, err := n.Resolve(ctx, name)
		check(err)
		if pub.Sequence != 3 || pub.Feed.ToxID == "" {
			panic("missing updated contact")
		}
		tip, err := n.Retention(ctx, id, name, pub.Sequence)
		check(err)
		if tip.Pinned || tip.Sharing || !tip.Following {
			panic("claim copied to new revision")
		}
		pub, err = n.Revision(ctx, name, 1)
		check(err)
		state, err := n.Retention(ctx, id, name, pub.Sequence)
		check(err)
		if pub.Feed.Title != "Offline" || pub.Feed.ToxID != "" || !state.Pinned || !state.Following || state.Sharing {
			panic("offline retention")
		}
		check(n.Unpin(ctx, id, name, pub.Sequence))
		check(n.Unfollow(ctx, id, name))
	default:
		panic("unknown test mode")
	}
	check(n.Close())
}

func talk(ctx context.Context, n *myco.Node, p pipe, initiator bool, publisher myco.AccountID, local []byte, name string) {
	key := make([]byte, 32)
	rand.Read(key)
	me, err := n.CreateToxIdentity(ctx, key)
	check(err)
	dht, err := n.ToxDHTKey(ctx, me)
	check(err)
	p.send([]byte(me))
	p.send(dht[:])
	peer := string(p.read())
	remote := [32]byte(p.read())
	check(n.SetContact(ctx, me, peer, myco.Approved))
	h, err := n.OpenToxSession(ctx, me, peer, remote, initiator)
	check(err)
	defer h.Close()
	var packet []byte
	if initiator {
		packet, err = h.Handshake(ctx, nil)
		check(err)
		p.send(packet)
	}
	for range 2 {
		packet, err = h.Handshake(ctx, p.read())
		check(err)
		if packet != nil {
			p.send(packet)
		}
	}
	proof, err := h.Confirm(ctx)
	check(err)
	p.send(proof)
	_, err = h.Receive(ctx, p.read())
	check(err)
	feed := myco.Feed{Title: "Independent", Description: "Private contact policy", ToxID: me}
	deadline := time.Now().Add(time.Hour)
	if initiator {
		changeHint(ctx, n, p, publisher, feed, deadline)
	} else {
		observeHint(ctx, n, p, name, me, peer)
		_, err = n.Publish(ctx, publisher, feed, deadline)
		check(err)
	}
	check(n.LockAccount(publisher))
	_, err = n.Publish(ctx, publisher, feed, deadline)
	if err != myco.ErrLocked {
		panic("locked publisher")
	}
	defer func() {
		check(n.LockToxIdentity(me))
		_, err := h.SendText(ctx, "revoked")
		if err != myco.ErrContact {
			panic("chat after lock")
		}
		check(n.LoadAccount(ctx, publisher, local))
		feed.ToxID = ""
		updated, err := n.Publish(ctx, publisher, feed, deadline)
		check(err)
		if updated.Feed.ToxID != "" {
			panic("contact retained")
		}
	}()
	const message = "private across processes"
	if initiator {
		sent, err := h.SendText(ctx, message)
		check(err)
		p.send(sent.Packet)
		_, err = h.SendText(ctx, "paused")
		if err != myco.ErrPending {
			panic("unbounded send")
		}
		_, err = h.Receive(ctx, p.read())
		check(err)
		state, err := h.Delivery(ctx, sent.Sequence)
		check(err)
		if state != myco.Acknowledged {
			panic("missing delivery")
		}
		reply, err := h.Receive(ctx, p.read())
		check(err)
		if reply.Text != "received" {
			panic("reply")
		}
		p.send(reply.Reply)
		return
	}
	e, err := h.Receive(ctx, p.read())
	check(err)
	if e.Text != message {
		panic("private text")
	}
	p.send(e.Reply)
	reply, err := h.SendText(ctx, "received")
	check(err)
	p.send(reply.Packet)
	_, err = h.Receive(ctx, p.read())
	check(err)
}

// INT-004 and WEB-003. Change a real signed public contact hint while
// both peers still hold their original authenticated private session.
func changeHint(ctx context.Context, n *myco.Node, p pipe, account myco.AccountID, feed myco.Feed, deadline time.Time) {
	key := make([]byte, 32)
	rand.Read(key)
	other, err := n.CreateToxIdentity(ctx, key)
	check(err)
	route, err := n.ToxDHTKey(ctx, other)
	check(err)
	for _, hint := range []string{feed.ToxID, other} {
		feed.ToxID = hint
		pub, err := n.Publish(ctx, account, feed, deadline)
		check(err)
		check(n.AllowSharing(ctx, account, pub.Name, pub.Sequence))
		shared, err := n.SharedPublication(ctx, pub.Name)
		check(err)
		p.send(shared.Signed)
		p.send(shared.RSS)
	}
	// The routing hint comes from the fixture, independently of the feed.
	p.send(route[:])
	check(n.LockToxIdentity(other))
}

func observeHint(ctx context.Context, n *myco.Node, p pipe, name, me, peer string) {
	before, err := n.Resolve(ctx, name)
	check(err)
	if before.Feed.ToxID != "" {
		panic("implicit contact")
	}
	for i := range 2 {
		notice := n.WatchPublications()
		current, err := n.ImportPublication(ctx, name, p.read(), p.read())
		check(err)
		expectNotice(notice, true)
		hint := current.Feed.ToxID
		if current.Sequence != before.Sequence+1 || hint == "" || (hint == peer) != (i == 0) {
			panic("unexpected signed hint")
		}
		original, err := n.Contact(ctx, me, peer)
		check(err)
		if original != myco.Approved {
			panic("lost contact")
		}
		if i == 1 {
			state, err := n.Contact(ctx, me, hint)
			check(err)
			route := [32]byte(p.read())
			refused, err := n.OpenToxSession(ctx, me, hint, route, true)
			if state != myco.Unknown || err != myco.ErrContact || refused != nil {
				panic("public hint authorized chat")
			}
		}
		before = current
	}
}
