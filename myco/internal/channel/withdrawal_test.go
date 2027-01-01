// Measure relay replacement independently from routing key discovery.
// All disposable peers use the same public library as host applications.
package channel_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base32"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco"
	"github.com/cjtrowbridge/libmyco/myco/internal/channel"
)

func relayHint(identity ed25519.PrivateKey, relay *ecdh.PrivateKey) myco.Introduction {
	key := channel.Pub(identity)
	raw := append([]byte(".onion checksum"), key[:]...)
	digest := sha3.Sum256(append(raw, 3))
	label := append(key[:], digest[:2]...)
	addr := strings.ToLower(base32.StdEncoding.EncodeToString(append(label, 3))) + ".onion"
	return myco.Introduction{Protocol: "tox", Onion: addr, Port: 33445, Identity: strings.ToUpper(hex.EncodeToString(relay.PublicKey().Bytes())), Expires: time.Now().Unix() + 600}
}

func TestDSC004ToxWithdrawal(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	a, b := routingNode(t), routingNode(t)
	local := randBytes()
	first, err := a.CreateToxIdentity(ctx, local)
	check(err)
	second, err := b.CreateToxIdentity(ctx, randBytes())
	check(err)
	check(a.SetContact(ctx, first, second, myco.Approved))
	check(b.SetContact(ctx, second, first, myco.Approved))
	left, err := a.ToxDHTKey(ctx, first)
	check(err)
	right, err := b.ToxDHTKey(ctx, second)
	check(err)
	relay, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(err)
	identity := channel.MakeKey(t)
	starter := routingNode(t)
	old := relayHint(identity, relay)
	check(starter.SetPublicIntroductions(ctx, []myco.Introduction{old}))
	send := func(reverse bool) {
		x, err := a.OpenToxSession(ctx, first, second, right, !reverse)
		check(err)
		y, err := b.OpenToxSession(ctx, second, first, left, reverse)
		check(err)
		sessions := [2]*myco.ToxSession{x, y}
		pins := [2][32]byte{left, right}
		if reverse {
			sessions[0], sessions[1] = y, x
			pins[0], pins[1] = right, left
		}
		deliverChat(t, ctx, sessions, pins, relay, identity, "valid")
	}
	send(false)
	check(starter.Close())
	_, err = starter.PublicDocument(ctx, "GET", "/peers")
	if err != myco.ErrClosed {
		t.Fatal("starter survived")
	}
	relay, err = ecdh.X25519().GenerateKey(rand.Reader)
	check(err)
	identity = channel.MakeKey(t)
	replacement := routingNode(t)
	current := relayHint(identity, relay)
	check(replacement.SetPublicIntroductions(ctx, []myco.Introduction{current}))
	xml, err := replacement.PublicDocument(ctx, "GET", "/peers")
	check(err)
	found, err := myco.ParseIntroductions(xml.Body)
	check(err)
	if len(found) != 1 || found[0] != current || found[0].Identity == old.Identity || found[0].Onion == old.Onion {
		t.Fatal("stale introduction")
	}
	send(true)
	check(a.LockToxIdentity(first))
	check(a.LoadToxIdentity(ctx, first, local))
	fresh, err := a.ToxDHTKey(ctx, first)
	check(err)
	if fresh == left {
		t.Fatal("routing identity persisted")
	}
	// A permanent contact and relay address alone cannot recover a routing key.
	permanent, err := hex.DecodeString(first[:64])
	check(err)
	for _, missing := range [][32]byte{{}, [32]byte(permanent)} {
		_, err = b.OpenToxSession(ctx, second, first, missing, true)
		if err != myco.ErrSession {
			t.Fatal("implicit discovery")
		}
	}
	// A locally approved old routing key still fails mutual relay registration.
	x, err := a.OpenToxSession(ctx, first, second, right, true)
	check(err)
	y, err := b.OpenToxSession(ctx, second, first, left, false)
	check(err)
	deliverChat(t, ctx, [2]*myco.ToxSession{x, y}, [2][32]byte{fresh, right}, relay, identity, "stale")
	check(x.Close())
	check(y.Close())
	left = fresh
	send(false)
}
