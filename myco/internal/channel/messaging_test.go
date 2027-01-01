// Verify both protocols across isolated onion and third-party paths.
// All disposable peers use the same public library as host applications.
package channel_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco"
	"github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/ipfs"
	"github.com/cjtrowbridge/libmyco/myco/internal/tox"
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
			deliverChat(t, ctx, sessions, peers, secret, channel.MakeKey(t), mode)
		})
	}
}

func deliverChat(t *testing.T, ctx context.Context, sessions [2]*myco.ToxSession, peers [2][32]byte, secret *ecdh.PrivateKey, identity ed25519.PrivateKey, mode string) {
	t.Helper()
	pin := [32]byte(secret.PublicKey().Bytes())
	var clients, hosts [2]*channel.Circuit
	for i := range 2 {
		clients[i], hosts[i] = channel.MeetingAt(t, "block", identity)
	}
	if mode == "wrong" {
		peers[0] = [32]byte{42}
	}
	done := make(chan error, 1)
	go func() {
		err := channel.RelayPair(ctx, hosts[0], hosts[1], [32]byte(secret.Bytes()), peers, tox.Text)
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
				route, _ := channel.Plan(channel.LocalPeer{Key: pin, Onion: clients[i].TestOnion(), Pinned: true}, channel.ChatPort)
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

func TestNET001RemoteBlock(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	source, err := myco.Open(ctx, myco.Config{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	id, err := source.GenerateCredentials(ctx, randBytes())
	if err != nil {
		t.Fatal(err)
	}
	pub, err := source.Publish(ctx, id, myco.Feed{Title: "Test", Description: "Pinned"}, time.Now().Add(time.Hour))
	if err != nil || source.AllowSharing(ctx, id, pub.Name, pub.Sequence) != nil {
		t.Fatal("publication", err)
	}
	req, err := myco.BlockRequest(pub.FeedCID)
	if err != nil {
		t.Fatal(err)
	}
	want, err := source.BlockReply(ctx, pub.Name, req)
	if err != nil {
		t.Fatal(err)
	}
	client, server := channel.Devices(t)
	policy := channel.LocalPeer{Key: client.Expected, IPv4: netip.MustParseAddr("8.8.8.8"), PublicTCP: true, Hostname: "peer.example.org"}
	route, err := channel.Plan(policy, channel.BlockPort)
	if err != nil {
		t.Fatal(err)
	}
	const target = "8.8.8.8:4001\x00"
	c := channel.RemoteCircuit(t, ctx, target, "denied", nil)
	c.SetTestDeadline(time.Now().Add(10 * time.Second))
	_, err = route.RequestBlock(ctx, c, client, req)
	if err != channel.ErrLink {
		t.Fatal("denied port")
	}
	c = channel.RemoteCircuit(t, ctx, target, "valid", func(raw net.Conn) error {
		conn, err := ipfs.Negotiate(ctx, raw, server.Host, server.Expected, true, ipfs.Bitswap)
		if err != nil {
			return err
		}
		var packet [45]byte
		_, err = io.ReadFull(conn, packet[:])
		if err != nil || !bytes.Equal(packet[:], req) {
			return channel.ErrLink
		}
		_, err = conn.Write(want)
		return err
	})
	response, err := route.RequestBlock(ctx, c, client, req)
	if err != nil || !bytes.Equal(response, want) {
		t.Fatal("failed retry", err)
	}
	stored, err := source.Resolve(ctx, pub.Name)
	if err != nil || stored.Root != pub.Root {
		t.Fatal("local content lost")
	}
	for _, mode := range []string{"empty", "substitution", "dns", "drop"} {
		route, _ = channel.Plan(policy, channel.BlockPort)
		c = channel.RemoteCircuit(t, ctx, target, mode, nil)
		_, err = route.RequestBlock(ctx, c, client, req)
		if err != channel.ErrLink {
			t.Fatal(mode)
		}
	}
}

func TestNET001RemoteChat(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	sessions, peers := chatContacts(t, false)
	secret, _ := ecdh.X25519().GenerateKey(rand.Reader)
	key := [32]byte(secret.PublicKey().Bytes())
	var addresses [2]chan io.ReadWriter
	var circuits [2]*channel.Circuit
	release := make(chan struct{})
	defer close(release)
	for i := range 2 {
		addresses[i] = make(chan io.ReadWriter, 1)
		circuits[i] = channel.RemoteCircuit(t, ctx, "8.8.8.8:33445\x00", "valid", func(conn net.Conn) error {
			addresses[i] <- conn
			<-release
			return nil
		})
	}
	done := make(chan error, 2)
	for i, h := range sessions {
		go func() {
			r, _ := channel.Plan(channel.LocalPeer{Key: key, PublicTCP: true, IPv4: netip.MustParseAddr("8.8.8.8")}, channel.ChatPort)
			first, err := h.StartRelay(ctx, key, []string{"private", ""}[i])
			var last myco.RelayEvent
			if err == nil {
				err = r.RelayText(ctx, circuits[i], key, first, func(raw []byte) ([]byte, error) {
					e, err := h.RelayStep(ctx, raw)
					last = e
					return e.Packet, err
				})
			}
			if !last.Done || last.Text != []string{"", "private"}[i] {
				err = channel.ErrLink
			}
			done <- err
		}()
	}
	var pair [2]io.ReadWriter
	for i := range 2 {
		select {
		case pair[i] = <-addresses[i]:
		case <-ctx.Done():
			t.Fatal("missing BEGIN")
		}
	}
	err := tox.Text.Pair(pair, [32]byte(secret.Bytes()), peers)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		err = <-done
		if err != nil {
			t.Fatal(err)
		}
	}
}
