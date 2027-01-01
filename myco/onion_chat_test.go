// Use a separate relay owner and two authenticated nodes without IPFS.
// Observe both prepared arms before starting the approved Tox sessions.
package myco

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
	"github.com/cjtrowbridge/libmyco/myco/internal/tox"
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
	host := newTrialRelay(t, ctx, lab)
	x, y, a, b := sessionPair(t)
	left := trialDirectory(t, ctx, lab, x.node)
	right := trialDirectory(t, ctx, lab, y.node)
	host.exchange(t, ctx, lab, mode, x, y, a, b, left, right)
}

type trialRelay struct {
	node   *Node
	docs   map[[32]byte][]byte
	local  []byte
	secret [32]byte
	pin    Introduction
}

func newTrialRelay(t *testing.T, ctx context.Context, lab *torlab.Lab) trialRelay {
	t.Helper()
	host := testNode(t, t.TempDir())
	docs := trialDirectory(t, ctx, lab, host)
	local := randomKey()
	address, err := host.CreateOnionIdentity(ctx, local)
	requireOK(t, err)
	secret := [32]byte(randomKey())
	pin := Introduction{"tox", address, 33445, fmt.Sprintf("%X", public(secret)), time.Now().Unix() + 120}
	return trialRelay{host, docs, local, secret, pin}
}

func (r trialRelay) exchange(t *testing.T, ctx context.Context, lab *torlab.Lab, mode string, x, y *ToxSession, a, b string, left, right map[[32]byte][]byte) {
	t.Helper()
	host, relay := r.node, r.pin
	fileMode := strings.HasPrefix(mode, "file-")
	success := mode == "text" || fileMode && mode != "file-block"
	var send, receive *relayFile
	budget := tox.Text
	if fileMode {
		send = trialPayload(t, mode)
		budget = send.budget()
		offer := FileOffer{Name: send.label, Size: len(send.data), Digest: sha256.Sum256(send.data)}
		if mode == "file-decline" {
			offer.Digest[0] ^= 1
		}
		receive = &relayFile{expected: offer}
	}
	local := bytes.Clone(r.local)
	first, err := x.node.ToxDHTKey(ctx, a)
	requireOK(t, err)
	second, err := y.node.ToxDHTKey(ctx, b)
	requireOK(t, err)
	peers := [2][32]byte{first, second}
	if mode == "wrong-peer" {
		peers[0] = public([32]byte(randomKey()))
	}
	if mode == "wrong-relay" {
		relay.Identity = fmt.Sprintf("%X", public([32]byte(randomKey())))
	}
	unlock := func(context.Context) ([]byte, error) {
		return local, nil
	}
	run := func(open torlink.GuardStream) error {
		err := host.runRelay(ctx, unlock, r.docs, open, r.secret, peers, budget)
		if !success {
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
		prefix := fmt.Sprintf("%x", randomKey())
		text := prefix + strings.Repeat("z", MaxText-len(prefix))
		if fileMode {
			text = ""
		}
		type outcome struct {
			event RelayEvent
			err   error
		}
		done := make(chan outcome, 1)
		go func() {
			e, err := x.relayExchange(ctx, relay, text, send, new(torlink.Contact), left, open)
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
			if (mode == "blocked" || mode == "file-block") && calls == 3 {
				requireOK(t, y.node.SetContact(ctx, b, a, Blocked))
			}
			return open(ctx, index)
		}
		got, err := y.relayExchange(ctx, relay, "", receive, new(torlink.Contact), right, guard)
		sent := <-done
		if fileMode {
			if x.node.fileBytes != 0 || y.node.fileBytes != 0 {
				t.Fatal("unreleased file buffers")
			}
			if success && mode != "file-decline" {
				checkTrialClip(t, mode, got.File)
				if got.File == nil || got.File.FileOffer != receive.expected || !bytes.Equal(got.File.Data, send.data) || sent.event.Canceled || got.Canceled {
					t.Fatal("file mismatch")
				}
			} else if got.File != nil || mode == "file-decline" && (!sent.event.Canceled || !got.Canceled) {
				t.Fatal("file released without authorization")
			}
		}
		if success {
			requireOK(t, sent.err)
			requireOK(t, err)
			if !got.Done || !sent.event.Done || got.Text != text || sent.event.Text != "" || got.Packet != nil || sent.event.Packet != nil {
				t.Fatal("delivery or receipt")
			}
		} else if err == nil || sent.err == nil || got.Done || sent.event.Done || got.Text != "" {
			t.Fatal("unauthorized receipt", err, sent.err)
		}
	}
	scheduledTrial(t, ctx, lab, nil, relay.Onion, 2, run, use)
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
	if x.node.runRelay(ctx, unlock, nil, refuse, secret, pair, tox.Text) != ErrDirectory {
		t.Fatal("uninitialized directory")
	}
	pair[1] = pair[0]
	if x.node.runRelay(ctx, unlock, nil, refuse, secret, pair, tox.Text) != ErrSession {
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

func TestMSG004PublishedRelay(t *testing.T) {
	for _, mode := range []string{"file-accept", "file-decline", "file-block"} {
		t.Run(mode, func(t *testing.T) {
			publishedRelay(t, mode)
		})
	}
}
