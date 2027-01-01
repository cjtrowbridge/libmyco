// Use a separate relay owner and two authenticated nodes without IPFS.
// Observe both prepared arms before starting the approved Tox sessions.
package myco

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

func TestMSG002PublishedRelay(t *testing.T) {
	for _, mode := range []string{"text", "wrong-peer", "wrong-relay", "blocked"} {
		t.Run(mode, func(t *testing.T) {
			publishedRelay(t, mode)
		})
	}
}

func publishedRelay(t *testing.T, mode string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	lab := torlab.New(t)
	host := testNode(t, t.TempDir())
	x, y, a, b := sessionPair(t)
	hostDocs := trialDirectory(t, ctx, lab, host)
	left := trialDirectory(t, ctx, lab, x.node)
	right := trialDirectory(t, ctx, lab, y.node)
	local := randomKey()
	address, err := host.CreateOnionIdentity(ctx, local)
	requireOK(t, err)
	first, err := x.node.ToxDHTKey(ctx, a)
	requireOK(t, err)
	second, err := y.node.ToxDHTKey(ctx, b)
	requireOK(t, err)
	peers := [2][32]byte{first, second}
	if mode == "wrong-peer" {
		peers[0] = public([32]byte(randomKey()))
	}
	secret := [32]byte(randomKey())
	relay := Introduction{"tox", address, 33445, fmt.Sprintf("%X", public(secret)), time.Now().Unix() + 120}
	if mode == "wrong-relay" {
		relay.Identity = fmt.Sprintf("%X", public([32]byte(randomKey())))
	}
	unlock := func(context.Context) ([]byte, error) {
		return local, nil
	}
	run := func(open torlink.GuardStream) error {
		err := host.runRelay(ctx, unlock, hostDocs, open, secret, peers)
		if mode != "text" {
			if err == nil {
				return ErrSession
			}
			return nil
		}
		return err
	}
	use := func(open torlink.GuardStream, firstReady <-chan struct{}) {
		if [32]byte(local) != [32]byte{} {
			t.Fatal("service key retained")
		}
		text := strings.Repeat("z", MaxText)
		type outcome struct {
			event RelayEvent
			err   error
		}
		done := make(chan outcome, 1)
		go func() {
			e, err := x.relayText(ctx, relay, text, new(torlink.Contact), left, open)
			done <- outcome{e, err}
		}()
		select {
		case <-firstReady:
		case result := <-done:
			t.Fatal("first client failed", result.err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		calls := 0
		guard := func(ctx context.Context, index int) (net.Conn, error) {
			calls++
			if mode == "blocked" && calls == 3 {
				requireOK(t, y.node.SetContact(ctx, b, a, Blocked))
			}
			return open(ctx, index)
		}
		got, err := y.relayText(ctx, relay, "", new(torlink.Contact), right, guard)
		sent := <-done
		if mode == "text" {
			requireOK(t, sent.err)
			requireOK(t, err)
			if !got.Done || !sent.event.Done || got.Text != text || sent.event.Text != "" || got.Packet != nil || sent.event.Packet != nil {
				t.Fatal("delivery or receipt")
			}
		} else if err == nil || sent.err == nil || got.Done || sent.event.Done || got.Text != "" {
			t.Fatal("unauthorized receipt", err, sent.err)
		}
	}
	scheduledTrial(t, ctx, lab, nil, address, 2, run, use)
	for _, n := range []*Node{host, x.node, y.node} {
		_, err = n.IPFSPeerID(ctx, randomKey())
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unexpected device", err)
		}
	}
}

func TestNET002RelayApproval(t *testing.T) {
	ctx := t.Context()
	x, y, _, _ := sessionPair(t)
	defer y.Close()
	secret := [32]byte(randomKey())
	relay := Introduction{"tox", onionAddress([32]byte{1}), 33445, fmt.Sprintf("%X", public(secret)), time.Now().Unix() + 120}
	var calls int
	refuse := func(context.Context, int) (net.Conn, error) {
		calls++
		return nil, torlink.ErrLink
	}
	pair := [2][32]byte{public([32]byte(randomKey())), public([32]byte(randomKey()))}
	unlock := func(context.Context) ([]byte, error) {
		return randomKey(), nil
	}
	if x.node.runRelay(ctx, unlock, nil, refuse, secret, pair) != ErrDirectory {
		t.Fatal("uninitialized directory")
	}
	pair[1] = pair[0]
	if x.node.runRelay(ctx, unlock, nil, refuse, secret, pair) != ErrSession {
		t.Fatal("duplicate peer")
	}
	_, err := x.relayText(ctx, relay, "hello", nil, nil, refuse)
	if err != torlink.ErrLink {
		t.Fatal("unavailable", err)
	}
	_, err = x.relayText(ctx, relay, "again", nil, nil, refuse)
	if err == nil {
		t.Fatal("stale contact")
	}
	relay.Port = 4001
	_, err = y.relayText(ctx, relay, "", nil, nil, refuse)
	if err != ErrIntroduction || calls != 0 {
		t.Fatal("invalid route")
	}
}
