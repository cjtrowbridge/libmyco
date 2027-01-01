// Consume a real upload from the isolated worker through a second node.
// Prearrange both rendezvous paths before delivering any remote input.
package myco

import (
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

func replyDescriptor(period torlink.Period, doc []byte) func(*torlab.Terminal) error {
	return func(p *torlab.Terminal) error {
		p.Stream = 1
		raw, err := p.Read(13)
		if err != nil || len(raw) != 0 {
			return torlab.ErrLink
		}
		err = p.Send(4, nil)
		if err != nil {
			return err
		}
		req, err := p.Read(2)
		want := "GET /tor/hs/3/" + base64.RawStdEncoding.EncodeToString(period.Blinded[:]) + " HTTP/1.0\r\n\r\n"
		if err != nil || string(req) != want {
			return torlab.ErrLink
		}
		data := append([]byte("HTTP/1.0 200 OK\r\nContent-Length: "+strconv.Itoa(len(doc))+"\r\n\r\n"), doc...)
		for len(data) > 0 {
			n := min(498, len(data))
			err = p.Send(2, data[:n])
			if err != nil {
				return err
			}
			data = data[n:]
		}
		return p.Send(3, []byte{6})
	}
}

func TestDSC003PublishedPeers(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	lab := torlab.New(t)
	host, reader := testNode(t, t.TempDir()), testNode(t, t.TempDir())
	input := TorDirectory{Authorities: []string{lab.Pin}, Certificates: map[string][]byte{lab.Pin: []byte(lab.Cert)}, Consensus: []byte(lab.Consensus)}
	for _, n := range []*Node{host, reader} {
		_, err := n.InitializeTorDirectory(ctx, randomKey(), input)
		requireOK(t, err)
	}
	local := randomKey()
	address, err := host.CreateOnionIdentity(ctx, local)
	requireOK(t, err)
	key, ok := onionKey(address)
	if !ok {
		t.Fatal("onion address")
	}
	numbers, current, err := lab.Snapshot.Periods(time.Now())
	requireOK(t, err)
	period, err := torlink.Derive(key, numbers[current])
	requireOK(t, err)
	offers := make(chan []byte, 1)
	var registrations int
	batch, err := host.startService(ctx, local, lab.Docs, func(context.Context, int) (net.Conn, error) {
		slot := registrations
		registrations++
		return lab.Stream(t, -1, func(p *torlab.Terminal) error {
			_, err := p.Read(32)
			if err != nil {
				return err
			}
			err = p.Send(38, []byte{0})
			if err != nil || slot != current {
				return err
			}
			select {
			case raw := <-offers:
				return p.Send(35, raw)
			case <-ctx.Done():
				return ctx.Err()
			}
		}), nil
	})
	requireOK(t, err)
	defer batch.Close()
	target, err := torlink.FetchTarget(lab.Snapshot, lab.Docs, key, time.Now())
	requireOK(t, err)
	var saved []byte
	for i := range 16 {
		index, _, err := batch.Next()
		requireOK(t, err)
		wire := make(chan []byte, 1)
		conn := lab.Stream(t, index, receiveDescriptor(wire, false))
		requireOK(t, batch.Post(ctx, conn, 0, lab.Docs))
		doc := <-wire
		if i/8 == current && index == target.Index() {
			saved = doc
		}
	}
	if saved == nil {
		t.Fatal("missing selected replica")
	}
	build := func(n *Node, index int, act func(*torlab.Terminal) error) *torlink.Circuit {
		conn := lab.Stream(t, index, act)
		c, err := n.transport.Build(ctx, conn, n.directory, 0, index, lab.Docs)
		requireOK(t, err)
		t.Cleanup(func() {
			c.Close()
		})
		return c
	}
	fetch := build(reader, target.Index(), replyDescriptor(period, saved))
	intro, err := fetch.Fetch(ctx, target, nil, lab.Snapshot, lab.Docs)
	requireOK(t, err)
	meeting := make(chan []byte, 1)
	joined := make(chan *torlab.Terminal, 1)
	client := build(reader, 4, func(p *torlab.Terminal) error {
		cookie, err := p.Read(33)
		if err != nil {
			return err
		}
		err = p.Send(39, nil)
		if err != nil {
			return err
		}
		select {
		case data := <-meeting:
			if len(data) != 84 || !bytes.Equal(cookie, data[:20]) {
				return torlab.ErrLink
			}
			err = p.Send(37, data[20:])
			joined <- p
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	server := build(host, 4, func(p *torlab.Terminal) error {
		data, err := p.Read(36)
		if err != nil {
			return err
		}
		meeting <- data
		select {
		case other := <-joined:
			return torlab.Bridge(other, p, false)
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	if reader.transport.Join(ctx, batch, current, server) != torlink.ErrLink || host.transport.Join(ctx, batch, current, client) != torlink.ErrLink || host.transport.Join(ctx, batch, -1, server) != torlink.ErrLink {
		t.Fatal("foreign circuit or invalid period")
	}
	_, err = client.Reserve(ctx)
	requireOK(t, err)
	m, raw, err := client.Request(intro.Offer)
	requireOK(t, err)
	deliver := build(reader, intro.Index, func(p *torlab.Terminal) error {
		raw, err := p.Read(34)
		if err != nil {
			return err
		}
		offers <- raw
		return p.Send(40, []byte{0, 0, 0})
	})
	requireOK(t, deliver.Deliver(ctx, raw))
	done := make(chan error, 1)
	go func() {
		done <- host.serveDocument(ctx, batch, current, server)
	}()
	requireOK(t, client.Await(ctx, m))
	// The service must resolve the latest grant after the meeting.
	want := []Introduction{
		{"ipfs", address, 4001, AccountID{3}.Name(), time.Now().Unix() + 600},
		{"tox", address, 33445, strings.Repeat("AB", 32), time.Now().Unix() + 600},
	}
	requireOK(t, host.SetPublicIntroductions(ctx, want))
	_, err = client.PeerFeed(ctx, [32]byte{1})
	if err != torlink.ErrLink {
		t.Fatal("wrong service identity")
	}
	got, err := readHints(ctx, client, period.Subcredential)
	requireOK(t, err)
	requireOK(t, <-done)
	if !slices.Equal(got, want) {
		t.Fatal("peer feed changed")
	}
	doc, err := reader.PublicDocument(ctx, "GET", "/peers")
	requireOK(t, err)
	if !bytes.Equal(doc.Body, peerRSS(nil, 0)) {
		t.Fatal("hints automatically republished")
	}
	requireOK(t, host.SetSuspended(ctx, true))
	if host.transport.Join(ctx, batch, current, server) != torlink.ErrLink {
		t.Fatal("suspended service accepted meeting")
	}
}
