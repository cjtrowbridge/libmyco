// Replace the starter through an authenticated peer feed with a local pin.
// Reload a known contact and keep routing-key recovery independent of discovery.
package myco

import (
	"context"
	"testing"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

func TestDSC004ScheduledWithdrawal(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	lab := torlab.New(t)
	one, two := testNode(t, t.TempDir()), testNode(t, t.TempDir())
	left, right := trialDirectory(t, ctx, lab, one), trialDirectory(t, ctx, lab, two)
	key := randomKey()
	a, err := one.CreateToxIdentity(ctx, key)
	requireOK(t, err)
	b, err := two.CreateToxIdentity(ctx, randomKey())
	requireOK(t, err)
	requireOK(t, one.SetContact(ctx, a, b, Approved))
	requireOK(t, two.SetContact(ctx, b, a, Approved))
	first := verifyAnnouncement(t, ctx, one, two, a, b, 1)
	second := verifyAnnouncement(t, ctx, two, one, b, a, 1)
	send := func(relay trialRelay, route [32]byte, reverse bool, mode string) {
		t.Helper()
		x, err := one.OpenToxSession(ctx, a, b, second, !reverse)
		requireOK(t, err)
		y, err := two.OpenToxSession(ctx, b, a, route, reverse)
		requireOK(t, err)
		if reverse {
			relay.exchange(t, ctx, lab, mode, y, x, b, a, right, left)
		} else {
			relay.exchange(t, ctx, lab, mode, x, y, a, b, left, right)
		}
	}
	starter := newTrialRelay(t, ctx, lab)
	send(starter, first, false, "text")
	requireOK(t, starter.node.Close())
	if starter.node.directory != nil {
		t.Fatal("starter directory retained")
	}
	replacement := newTrialRelay(t, ctx, lab)
	if starter.pin.Onion == replacement.pin.Onion || starter.pin.Identity == replacement.pin.Identity {
		t.Fatal("starter reused")
	}
	verifyReplacement(t, ctx, lab, two, right, replacement.pin)
	send(replacement, first, true, "text")
	requireOK(t, one.LockToxIdentity(a))
	requireOK(t, one.LoadToxIdentity(ctx, a, key))
	second = verifyAnnouncement(t, ctx, two, one, b, a, 2)
	current := verifyAnnouncement(t, ctx, one, two, a, b, 2)
	if first == current {
		t.Fatal("routing identity persisted")
	}
	_, err = two.OpenToxSession(ctx, b, a, [32]byte{}, true)
	if err != ErrSession {
		t.Fatal("missing peer key")
	}
	send(replacement, first, true, "stale")
	send(replacement, current, true, "text")
}

func verifyReplacement(t *testing.T, ctx context.Context, lab *torlab.Lab, reader *Node, docs map[[32]byte][]byte, pin Introduction) {
	t.Helper()
	guide := testNode(t, t.TempDir())
	catalog := trialDirectory(t, ctx, lab, guide)
	key := randomKey()
	address, err := guide.CreateOnionIdentity(ctx, key)
	requireOK(t, err)
	requireOK(t, guide.SetPublicIntroductions(ctx, []Introduction{pin}))
	run := func(open torlink.GuardStream) error {
		return guide.runService(ctx, func(context.Context) ([]byte, error) {
			return key, nil
		}, catalog, open)
	}
	use := func(open torlink.GuardStream, _ <-chan struct{}) {
		got, err := reader.discoverPeers(ctx, address, new(torlink.Contact), docs, open)
		requireOK(t, err)
		if len(got) != 1 || got[0] != pin {
			t.Fatal("unapproved replacement")
		}
	}
	serviceTrial(t, ctx, lab, guide, address, 1, run, use)
	requireOK(t, guide.Close())
}
