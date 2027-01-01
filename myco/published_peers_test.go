// Consume a real upload from the isolated worker through a second node.
// Authenticate the host guard before the client chooses a meeting relay.
package myco

import (
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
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
	publishedPair(t, "peers")
}

func publishedPair(t *testing.T, mode string) {
	retaining := strings.HasPrefix(mode, "follow-")
	rounds := 1
	if mode == "routing" || mode == "follow-complete" || mode == "follow-withdraw" {
		rounds = 2
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Duration(rounds)*15*time.Second)
	defer cancel()
	lab := torlab.New(t)
	host, reader := testNode(t, t.TempDir()), testNode(t, t.TempDir())
	hostDocs, docs := trialDirectory(t, ctx, lab, host), trialDirectory(t, ctx, lab, reader)
	local := randomKey()
	address, err := host.CreateOnionIdentity(ctx, local)
	requireOK(t, err)
	unlock := func(context.Context) ([]byte, error) {
		return local, nil
	}
	var blocks blockTrial
	if mode != "peers" {
		blocks = prepareBlocks(t, host, reader, address)
		if retaining {
			blocks.replicate(t, host)
		}
		if mode == "routing" {
			blocks.seedRouting(t, host)
		}
		if mode == "wrong-reader" {
			blocks.readerID = AccountID{7}.Name()
		}
	}
	run := func(publish torlink.GuardStream) error {
		if mode == "peers" {
			return host.runService(ctx, unlock, hostDocs, publish)
		}
		if mode == "routing" || mode == "router-block" {
			return host.runRouting(ctx, unlock, hostDocs, publish, blocks.hostKey, blocks.readerID)
		}
		return host.runBlocks(ctx, unlock, hostDocs, publish, blocks.hostKey, blocks.readerID, blocks.feed.Name)
	}
	use := func(open torlink.GuardStream, rearmed <-chan struct{}) {
		if [32]byte(local) != [32]byte{} {
			t.Fatal("credential lifetime")
		}
		// The service must resolve the latest grant after publication.
		want := []Introduction{
			{"ipfs", address, 4001, AccountID{3}.Name(), time.Now().Unix() + 600},
			{"tox", address, 33445, strings.Repeat("AB", 32), time.Now().Unix() + 600},
		}
		requireOK(t, host.SetPublicIntroductions(ctx, want))
		if retaining {
			blocks.sync(t, ctx, mode, host, reader, docs, open)
		} else if mode == "routing" {
			blocks.routes(t, ctx, reader, docs, open, rearmed)
		} else if mode != "peers" {
			blocks.check(t, ctx, mode, host, reader, docs, open)
		} else {
			var contact torlink.Contact
			got, err := reader.discoverPeers(ctx, address, &contact, docs, open)
			requireOK(t, err)

			_, err = reader.discoverPeers(ctx, onionAddress([32]byte{9}), &contact, docs, open)
			if err != torlink.ErrLink {
				t.Fatal("switched contact")
			}
			if !slices.Equal(got, want) {
				t.Fatal("peer feed changed")
			}
			doc, err := reader.PublicDocument(ctx, "GET", "/peers")
			requireOK(t, err)
			if !bytes.Equal(doc.Body, peerRSS(nil, 0)) {
				t.Fatal("hints automatically republished")
			}
		}
	}
	serviceTrial(t, ctx, lab, host, address, rounds, run, use)
}

func trialDirectory(t *testing.T, ctx context.Context, lab *torlab.Lab, n *Node) map[[32]byte][]byte {
	t.Helper()
	return installTrialDirectory(t, ctx, lab, n, randomKey(), true)
}

func installTrialDirectory(t *testing.T, ctx context.Context, lab *torlab.Lab, n *Node, key []byte, firstUse bool) map[[32]byte][]byte {
	t.Helper()
	seed := directorySeed(t, lab, lab.Consensus, lab.Cert)
	_, err := n.bootstrapDirectory(ctx, key, []string{lab.Pin}, firstUse, seed)
	requireOK(t, err)
	cache, err := n.transport.ColdDescriptors(n.directory, seed)
	requireOK(t, err)
	first, err := cache.Step(ctx, nil)
	if err != nil || first != nil {
		t.Fatal("incomplete cache", err)
	}
	docs, err := cache.Step(ctx, nil)
	requireOK(t, err)
	return docs
}

func serviceTrial(t *testing.T, ctx context.Context, lab *torlab.Lab, host *Node, address string, rounds int, run func(torlink.GuardStream) error, use func(torlink.GuardStream, <-chan struct{})) {
	t.Helper()
	scheduledTrial(t, ctx, lab, func() {
		requireOK(t, host.SetSuspended(ctx, true))
	}, address, rounds, run, use)
}

func scheduledTrial(t *testing.T, ctx context.Context, lab *torlab.Lab, stop func(), address string, rounds int, run func(torlink.GuardStream) error, use func(torlink.GuardStream, <-chan struct{})) {
	t.Helper()
	key, ok := onionKey(address)
	if !ok {
		t.Fatal("onion address")
	}
	numbers, current, err := lab.Snapshot.Periods(time.Now())
	requireOK(t, err)
	period, err := torlink.Derive(key, numbers[current])
	requireOK(t, err)
	offers := make(chan []byte, 1)
	saved := map[byte][]byte{}
	type replica struct {
		id  byte
		doc []byte
	}
	stored := make(chan replica, 8)
	meeting := make(chan []byte, 1)
	joined := make(chan *torlab.Terminal, 1)
	// The one-shot paired service self-terminates. Both prepared
	// circuits serve its current registration without a clock refill.
	paired := stop == nil
	rearmed := make(chan struct{})
	var first sync.Once
	reserve := func(p *torlab.Terminal) error {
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
	}
	hostReply := func(p *torlab.Terminal) error {
		data, err := p.Read(36)
		if err != nil {
			return err
		}
		meeting <- data
		select {
		case other := <-joined:
			if other.Hops[2].Hop.Identity != p.Hops[2].Hop.Identity {
				return torlab.ErrLink
			}
			if paired {
				first.Do(func() {
					close(rearmed)
				})
			}
			return torlab.Bridge(other, p, false)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	prepared := 0
	ready := make(chan struct{})

	attempt := 0
	publish := func(_ context.Context, index int) (net.Conn, error) {
		if index != 0 || attempt >= 19+rounds {
			return nil, torlink.ErrLink
		}
		step := attempt
		attempt++
		if step < 2 {
			slot := step
			return lab.Stream(t, -1, func(p *torlab.Terminal) error {
				_, err := p.Read(32)
				if err != nil {
					return err
				}
				err = p.Send(38, []byte{0})
				if err != nil || slot != current {
					return err
				}
				for range rounds {
					select {
					case raw := <-offers:
						err = p.Send(35, raw)
						if err != nil {
							return err
						}
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				return nil
			}), nil
		}
		if step < 18 {
			return lab.Stream(t, -1, func(p *torlab.Terminal) error {
				wire := make(chan []byte, 1)
				err := receiveDescriptor(wire, false)(p)
				if err != nil {
					return err
				}
				if (step-2)/8 == current {
					stored <- replica{p.Hops[2].Hop.Identity[0], <-wire}
				}
				return nil
			}), nil
		}
		slot := prepared
		prepared++
		var act func(*torlab.Terminal) error
		if paired || slot == current || slot >= 2 {
			act = hostReply
		}
		conn := lab.Stream(t, -1, act)
		if prepared == 2 {
			close(ready)
		} else if prepared == 3 {
			close(rearmed)
		}
		return conn, nil
	}
	deliver := func(p *torlab.Terminal) error {
		raw, err := p.Read(34)
		if err != nil {
			return err
		}
		offers <- raw
		return p.Send(40, []byte{0, 0, 0})
	}
	done := make(chan error, 1)
	go func() {
		done <- run(publish)
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal("worker failed", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	for range 8 {
		select {
		case r := <-stored:
			saved[r.id] = r.doc
		case <-ctx.Done():
			t.Fatal("missing replica")
		}
	}
	if len(saved) != 8 {
		t.Fatal("dispatch or credential lifetime")
	}
	calls := 0
	open := func(ctx context.Context, guard int) (net.Conn, error) {
		calls++
		if guard != 0 {
			t.Fatal("wrong primary")
		}
		switch (calls-1)%3 + 1 {
		case 1:
			return lab.Stream(t, -1, func(p *torlab.Terminal) error {
				doc := saved[p.Hops[2].Hop.Identity[0]]
				return replyDescriptor(period, doc)(p)
			}), nil
		case 2:
			return lab.Stream(t, -1, reserve), nil
		case 3:
			return lab.Stream(t, -1, deliver), nil
		default:
			t.Fatal("unexpected stream")
			return nil, torlink.ErrLink
		}
	}
	use(open, rearmed)
	if calls != 3*rounds {
		t.Fatal("unexpected client budget")
	}
	if paired {
		err := <-done
		if err != nil || prepared != 2 || attempt != 20 {
			t.Fatal("paired worker", err, attempt)
		}
		return
	}
	stop()
	select {
	case err := <-done:
		if err != context.Canceled || prepared != 1+rounds || attempt != 19+rounds {
			t.Fatal("worker did not retire", err)
		}
	case <-ctx.Done():
		t.Fatal("service still active")
	}
}

func TestNET003DiscoveryShutdown(t *testing.T) {
	n := testNode(t, t.TempDir())
	ctx := t.Context()
	_, err := n.discoverPeers(ctx, "invalid", nil, nil, nil)
	if err != ErrIntroduction {
		t.Fatal(err)
	}
	requireOK(t, n.SetSuspended(ctx, true))
	_, err = n.discoverPeers(ctx, onionAddress([32]byte{1}), nil, nil, nil)
	if err != ErrSuspended {
		t.Fatal(err)
	}
}

func TestNET003RendezvousSeparation(t *testing.T) {
	lab := torlab.New(t)
	s := lab.Snapshot
	now := time.Now()
	for _, idx := range []int{-1, 0, 5, len(s.Relays)} {
		_, err := s.Rendezvous(now, 0, idx, lab.Docs)
		if err == nil {
			t.Fatal("invalid introduction")
		}
	}
	s.Relays[4].Endpoint = s.Relays[2].Endpoint
	s.Relays[5].Endpoint = s.Relays[2].Endpoint
	_, err := s.Rendezvous(now, 0, 2, lab.Docs)
	if err == nil {
		t.Fatal("related rendezvous")
	}
	s.Relays[2].Endpoint = s.Relays[0].Endpoint
	_, err = s.Rendezvous(now, 0, 2, lab.Docs)
	if err == nil {
		t.Fatal("related guard")
	}
}
