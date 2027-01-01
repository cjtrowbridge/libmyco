// Check proposed paths under a synthetic snapshot without opening a stream.
// No name, identity, key or related network can fill two hop positions.
package directory

import (
	"bytes"
	"crypto/sha256"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestNET001StablePath(t *testing.T) {
	var descriptors [3][]byte
	var entries string
	for i := range 3 {
		raw := []byte("onion-key\nntor-onion-key " + encoded(bytes.Repeat([]byte{byte(i + 2)}, 32)) + "\nid ed25519 " + encoded(bytes.Repeat([]byte{byte(20 + i)}, 32)) + "\n")
		descriptors[i] = raw
		entry := strings.Replace(weighted(byte(i+1), "Fast"), "w Bandwidth", "pr Link=4-5 LinkAuth=1,3 Relay=2-4\nw Bandwidth", 1)
		entries += strings.Replace(entry, "192.0.2.7", []string{"192.0.2.7", "198.51.100.1", "203.0.113.5"}[i], 1)
	}
	relays, err := parseRelays([]byte("valid-until x\n" + entries + "directory-footer\n"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range relays {
		relays[i].Descriptor = sha256.Sum256(descriptors[i])
	}
	s := Snapshot{Consensus: Consensus{Method: 37, ValidAfter: start, ValidUntil: start.Add(time.Hour)}, Relays: relays, weights: guardWeights{single: 1}}
	sample := GuardSample{relays[0].Identity}
	indices := [3]int{0, 1, 2}
	run := func() (Path, error) {
		return s.StablePath(start, sample, indices, descriptors)
	}
	path, err := run()
	if err != nil {
		t.Fatal(err)
	}
	got, err := path.Hops(start)
	if err != nil || got[2].Ed25519[0] != 22 {
		t.Fatal("bad path")
	}
	_, err = path.Hops(s.ValidUntil)
	if err != ErrTime {
		t.Fatal(err)
	}
	for _, value := range []string{"Relay=3", "Relay=x", "Relay=4 Relay=4", "Relay=5-3"} {
		if supports(value, "Relay", 4) {
			t.Fatal(value)
		}
	}
	sample[0] = relays[2].Identity
	_, err = run()
	if err != ErrGuards {
		t.Fatal(err)
	}
	sample[0] = relays[0].Identity
	saved := relays[2]
	original := descriptors[2]
	for _, v := range []struct {
		policy                 string
		exit, bad, block, chat bool
	}{
		{"", true, false, false, false},
		{"p6 accept 1-65535\n", true, false, false, false},
		{"p accept 4001,33445\n", true, true, false, false},
		{"p accept 4001,33445\n", false, false, false, false},
		{"p reject 4001\n", true, false, false, true},
		{"p accept 4000-4002\n", true, false, true, false},
		{"p accept 4001-33445\np6 reject 1-65535\n", true, false, true, true},
	} {
		descriptors[2] = bytes.Replace(original, []byte("id ed25519"), []byte(v.policy+"id ed25519"), 1)
		relays[2].Descriptor = sha256.Sum256(descriptors[2])
		relays[2].Exit = v.exit
		relays[2].BadExit = v.bad
		p, err := run()
		if err != nil || p.hops[2].IPFSClient != v.block || p.hops[2].ToxClient != v.chat {
			t.Fatal(v, err)
		}
	}
	descriptors[2] = original
	relays[2] = saved
	for _, change := range []func(*Relay){
		func(r *Relay) {
			r.Endpoint = netip.MustParseAddrPort("192.0.3.8:9001")
		},
		func(r *Relay) {
			r.MiddleOnly = true
		},
		func(r *Relay) {
			r.protocols = "Relay=4"
		},
		func(r *Relay) {
			r.Descriptor = [32]byte{}
		},
	} {
		change(&relays[2])
		_, err = run()
		if err == nil {
			t.Fatal("invalid path")
		}
		relays[2] = saved
	}
	a, _ := s.Keys(0, descriptors[0], start)
	b, _ := s.Keys(1, descriptors[1], start)
	a.Family = []string{"example"}
	if !related(relays[0], relays[1], a, b) {
		t.Fatal("declared family")
	}
	a.Family = nil
	a.FamilyIDs = []string{"common"}
	b.FamilyIDs = []string{"common"}
	if !related(relays[0], relays[1], a, b) {
		t.Fatal("shared family")
	}
	_, err = parseRelays([]byte("valid-until x\npr Link=4\n"))
	if err != ErrFormat {
		t.Fatal(err)
	}
}
