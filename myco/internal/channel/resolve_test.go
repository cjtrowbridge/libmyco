// Authenticate a service independently of the proposed introduction.
// Reject stale or conflicting relay metadata without releasing any offer.
package channel

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

func TestSEC001ResolveIntroduction(t *testing.T) {
	for _, field := range []string{"", strings.Repeat("!", 88), strings.Repeat("A", 88)} {
		_, err := introIdentity([]byte("create2-formats 2\nintroduction-point " + field + "\n"))
		if err != ErrLink {
			t.Fatal("bad specifier length")
		}
	}
	key := makeKey(t)
	a, hops := endpoints(t, makeKey(t))
	hop := hops[2]
	hop.Introduction = true
	_, target, _, s, docs := replicas(t, pub(key), a[2])
	svc, err := NewService(pub(makeKey(t)), target.period.Subcredential)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	sign := func(h directory.Hop) []byte {
		raw, err := svc.Descriptor(key, target.number, 7, h, now)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := sign(hop)
	data, signer, _, err := target.period.openDescriptor(raw, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	multi := bytes.Replace(data, []byte("introduction-point "), []byte("introduction-point unsupported\nintroduction-point "), 1)
	index, offer, err := target.period.selectIntro(bytes.TrimSuffix(multi, []byte("\n")), signer, s, docs, now)
	if err != nil || index != 2 || offer != svc.Offer() {
		t.Fatal("multiple introductions", err)
	}
	for _, bad := range [][]byte{nil, append(data, bytes.Repeat([]byte("\nintroduction-point x"), 20)...)} {
		_, _, err = target.period.selectIntro(bad, signer, s, docs, now)
		if err != ErrLink {
			t.Fatal("invalid introduction list")
		}
	}
	found, err := target.period.resolve(raw, nil, s, docs, now)
	if err != nil || found.Index != 2 || found.Offer != svc.Offer() || found.Revision != 7 {
		t.Fatal("unresolved introduction", err)
	}
	deny := func(data []byte, prev *uint64, at time.Time) {
		t.Helper()
		got, err := target.period.resolve(data, prev, s, docs, at)
		if err != ErrLink || got != (Introduction{}) {
			t.Fatal("unauthorized introduction")
		}
	}
	deny(raw, &found.Revision, now)
	deny(raw, nil, s.ValidUntil)
	for i := range 4 {
		changed := hop
		switch i {
		case 0:
			changed.Identity[0] = 99
		case 1:
			changed.Ed25519[0]++
		case 2:
			changed.Ntor[0]++
		case 3:
			changed.Endpoint = hops[0].Endpoint
		}
		deny(sign(changed), nil, now)
	}
	s.Relays[2].MiddleOnly = true
	deny(raw, nil, now)
	s.Relays[2].MiddleOnly = false
	delete(docs, s.Relays[2].Descriptor)
	deny(raw, nil, now)
	s.Digest[0]++
	_, err = new(Circuit).Fetch(t.Context(), target, nil, s, docs)
	if err != ErrLink {
		t.Fatal("snapshot changed")
	}
}
