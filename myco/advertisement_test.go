// Deliver an advertisement over the current service descriptor and real device pins.
// A locally stopped admission worker must preserve the authorized cache entry.
package myco

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

func (source handoffNode) register(t *testing.T, ctx context.Context, lab *torlab.Lab, router handoffNode, name string) {
	t.Helper()
	session, stop := context.WithCancel(ctx)
	defer stop()
	run := func(open torlink.GuardStream) error {
		return router.n.runRegistration(session, router.unlock, router.docs, open, router.device, source.contact.Identity, name)
	}
	use := func(open torlink.GuardStream, _ <-chan struct{}) {
		err := source.n.announce(ctx, name, source.device, source.onion, router.contact, new(torlink.Contact), source.docs, open)
		requireOK(t, err)
	}
	scheduledTrial(t, ctx, lab, stop, router.contact.Onion, 1, run, use)
	if len(router.n.providers) != 1 || router.n.providers[0].peer != (Provider{source.contact.Identity, source.contact.Onion}) {
		t.Fatal("missing authenticated provider")
	}
}

func TestDSC002Registration(t *testing.T) {
	for _, mode := range []string{"accept", "sender", "name", "withdraw", "read-only"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			lab := torlab.New(t)
			host, router := handoffStore(t, lab), handoffStore(t, lab)
			p, err := host.n.Publish(ctx, host.id, sampleFeed(), time.Now().Add(time.Hour))
			requireOK(t, err)
			requireOK(t, host.n.AllowSharing(ctx, host.id, p.Name, p.Sequence))
			if mode == "accept" {
				host.register(t, ctx, lab, router, p.Name)
				return
			}
			sender, name := host.contact.Identity, p.Name
			if mode == "sender" {
				sender = AccountID{5}.Name()
			}
			if mode == "name" {
				name = router.id.Name()
			}
			session, stop := context.WithCancel(ctx)
			defer stop()
			run := func(open torlink.GuardStream) error {
				if mode == "read-only" {
					return router.n.runRouting(session, router.unlock, router.docs, open, router.device, sender)
				}
				return router.n.runRegistration(session, router.unlock, router.docs, open, router.device, sender, name)
			}
			use := func(open torlink.GuardStream, _ <-chan struct{}) {
				calls := 0
				guard := func(ctx context.Context, index int) (net.Conn, error) {
					calls++
					if calls == 3 && mode == "withdraw" {
						requireOK(t, host.n.StopSharing(ctx, host.id, p.Name))
					}
					return open(ctx, index)
				}
				err := host.n.announce(ctx, p.Name, host.device, host.onion, router.contact, new(torlink.Contact), host.docs, guard)
				if err != torlink.ErrLink {
					t.Fatal("accepted", err)
				}
			}
			scheduledTrial(t, ctx, lab, stop, router.contact.Onion, 1, run, use)
			if len(router.n.providers) != 0 {
				t.Fatal("unauthorized listing")
			}
		})
	}
}

func TestNET002RegistrationPolicy(t *testing.T) {
	ctx := t.Context()
	lab := torlab.New(t)
	source, router := handoffStore(t, lab), handoffStore(t, lab)
	p, err := source.n.Publish(ctx, source.id, sampleFeed(), time.Now().Add(time.Hour))
	requireOK(t, err)
	n := source.n
	announce := func(dest Introduction) error {
		return n.announce(ctx, p.Name, source.device, source.onion, dest, new(torlink.Contact), source.docs, nil)
	}
	if announce(Introduction{}) != ErrIntroduction || announce(router.contact) == nil {
		t.Fatal("unapproved announcement")
	}
	requireOK(t, n.AllowSharing(ctx, source.id, p.Name, p.Sequence))
	if announce(source.contact) != ErrIntroduction || announce(router.contact) != torlink.ErrLink {
		t.Fatal("self or missing route")
	}
	run := func(sender, name string) error {
		return router.n.runRegistration(ctx, router.unlock, router.docs, nil, router.device, sender, name)
	}
	if run(source.contact.Identity, "") != ErrRecord || run("", p.Name) != ErrIntroduction {
		t.Fatal("unknown admission target")
	}
	key, err := valueKey(p.Name)
	requireOK(t, err)
	wire := valueMessage(putValue, key, p.Signed)
	if !bytes.HasPrefix(unframe(wire), []byte{8, 0, 18, 44, '/', 'i', 'p', 'n', 's', '/'}) {
		t.Fatal("PUT_VALUE header")
	}
	_, _, err = ReadValue(p.Name, wire)
	if err != ErrRouting {
		t.Fatal("PUT as GET")
	}
	wire[len(wire)-1] ^= 1
	_, _, err = readValue(putValue, p.Name, wire)
	if err == nil {
		t.Fatal("damaged value")
	}
}
