// Exercise real net_crypto endpoints over two independent onion paths.
// Relay registration sees only DHT keys. No participant dials another.
package channel

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco"
)

func chatContacts(t *testing.T, wrong bool) ([2]*myco.ToxSession, [2][32]byte) {
	t.Helper()
	ctx := t.Context()
	var nodes [2]*myco.Node
	var ids [2]string
	var routing [2][32]byte
	var sessions [2]*myco.ToxSession
	for i := range 2 {
		n, err := myco.Open(ctx, myco.Config{DataDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		nodes[i] = n
		t.Cleanup(func() {
			n.Close()
		})
		id, err := n.CreateToxIdentity(ctx, randBytes())
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = id
		routing[i], err = n.ToxDHTKey(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
	}
	for i, n := range nodes {
		if i == 1 && wrong {
			fake, err := nodes[0].CreateToxIdentity(ctx, randBytes())
			if err != nil {
				t.Fatal(err)
			}
			ids[0] = fake
		}
		err := n.SetContact(ctx, ids[i], ids[1-i], myco.Approved)
		if err != nil {
			t.Fatal(err)
		}
		sessions[i], err = n.OpenToxSession(ctx, ids[i], ids[1-i], routing[1-i], i == 0)
		if err != nil {
			t.Fatal(err)
		}
	}
	return sessions, routing
}

func randBytes() []byte {
	k := make([]byte, 32)
	rand.Read(k)
	return k
}

func TestMSG002OnionChat(t *testing.T) {
	for _, mode := range []string{"wrong", "tamper", "identity", "valid"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			sessions, peers := chatContacts(t, mode == "identity")
			secret, _ := ecdh.X25519().GenerateKey(rand.Reader)
			deliverChat(t, ctx, sessions, peers, secret, makeKey(t), mode)
		})
	}
}

func deliverChat(t *testing.T, ctx context.Context, sessions [2]*myco.ToxSession, peers [2][32]byte, secret *ecdh.PrivateKey, identity ed25519.PrivateKey, mode string) {
	t.Helper()
	pin := [32]byte(secret.PublicKey().Bytes())
	var clients, hosts [2]*Circuit
	for i := range 2 {
		clients[i], hosts[i] = meetingAt(t, "block", identity)
	}
	if mode == "wrong" {
		peers[0] = [32]byte{42}
	}
	done := make(chan error, 1)
	go func() {
		err := RelayPair(ctx, hosts[0], hosts[1], [32]byte(secret.Bytes()), peers)
		hosts[0].Close()
		hosts[1].Close()
		done <- err
	}()
	type result struct {
		event myco.RelayEvent
		err   error
	}
	responses := make(chan result, 2)
	text := strings.Repeat("t", myco.MaxText)
	for i, h := range sessions {
		go func() {
			var latest myco.RelayEvent
			first, err := h.StartRelay(ctx, pin, []string{text, ""}[i])
			if err == nil {
				step := 0
				route, _ := plan(LocalPeer{Key: pin, Onion: clients[i].onion, Pinned: true}, chatPort)
				err = route.RelayText(ctx, clients[i], pin, first, func(raw []byte) ([]byte, error) {
					step++
					if mode == "tamper" && i == 0 && step == 4 {
						raw[4] ^= 1
					}
					event, err := h.RelayStep(ctx, raw)
					latest = event
					return event.Packet, err
				})
			}
			clients[i].Close()
			responses <- result{latest, err}
		}()
	}
	a, b := <-responses, <-responses
	err := <-done
	if mode == "valid" {
		if err != nil || a.err != nil || b.err != nil || !a.event.Done || !b.event.Done || a.event.Text+b.event.Text != text {
			t.Fatal("delivery", err, a.err, b.err)
		}
	} else if err == nil || a.event.Done || b.event.Done || a.event.Text+b.event.Text != "" {
		t.Fatal("unauthorized delivery")
	}
	if ctx.Err() != nil {
		t.Fatal("fixture timed out")
	}
}

func TestNET002ChatStream(t *testing.T) {
	ctx := t.Context()
	var c Circuit
	if c.openPort(true, "example.org:33445\x00") != ErrLink || new(Route).RelayText(ctx, &c, [32]byte{}, nil, nil) != ErrLink || RelayPair(ctx, &c, &c, [32]byte{}, [2][32]byte{}) != ErrLink {
		t.Fatal("unsafe target")
	}
	if c.chatStream(ctx, nil) != ErrLink {
		t.Fatal("unjoined")
	}
	c.mu.Lock()
	if c.chatStream(ctx, nil) != ErrLink {
		t.Fatal("busy")
	}
	c.mu.Unlock()
	client, server := meetingPair(t, "reject")
	go func() {
		sendRelay(client.link.conn, client.id, client.layers, 1, 1, []byte("127.0.0.1:33445\x00"))
	}()
	if server.chatStream(ctx, nil) != ErrLink {
		t.Fatal("accepted address")
	}
}

type failedWrite struct {
	io.Reader
	remaining int
}

func (s *failedWrite) Write(raw []byte) (int, error) {
	if s.remaining == 0 {
		return 0, io.ErrClosedPipe
	}
	s.remaining--
	return len(raw), nil
}

func TestNET003ChatFailure(t *testing.T) {
	for i := range 3 {
		r := &failedWrite{bytes.NewReader(make([]byte, 96)), i}
		err := relayFrames(r, make([]byte, 128), func([]byte) ([]byte, error) {
			return []byte{1}, nil
		})
		if err != ErrLink {
			t.Fatal("interrupted exchange")
		}
	}
	for _, mode := range []string{"before", "during"} {
		client, server := meetingPair(t, "block")
		if mode == "before" {
			client.link.Close()
		} else {
			server.link.Close()
		}
		if client.openPort(false, chatPort) == nil {
			t.Fatal("lost link")
		}
	}
}
