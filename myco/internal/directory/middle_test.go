// Compare deterministic tickets to signed middle-position weights.
// A related or unverified middle must never replace either endpoint.
package directory

import (
	"bytes"
	"crypto/sha256"
	"net/netip"
	"testing"
	"time"
)

func TestNET001MiddleWeights(t *testing.T) {
	line := "directory-footer\nbandwidth-weights Wgg=1 Wgd=0 Wmm=1 Wmg=2 Wme=3 Wmd=4"
	w, err := readWeights([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []uint64{2, 4, 6, 8, 2, 4} {
		r := Relay{Fast: true, Stable: true, Guard: i%2 == 1, Exit: i >= 2, BadExit: i >= 4, Bandwidth: 2}
		if w.middleWeight(r) != want {
			t.Fatal(i)
		}
	}
	_, err = readWeights([]byte(line + " Wmg=2"))
	if err != ErrFormat {
		t.Fatal("duplicate")
	}
	s := Snapshot{Consensus: Consensus{ValidAfter: start, ValidUntil: start.Add(time.Hour), Method: 37}, weights: w}
	docs := map[[32]byte][]byte{}
	for i := byte(1); i <= 4; i++ {
		raw := []byte("onion-key\nntor-onion-key " + encoded(bytes.Repeat([]byte{i}, 32)) + "\nid ed25519 " + encoded(bytes.Repeat([]byte{i + 10}, 32)) + "\n")
		digest := sha256.Sum256(raw)
		docs[digest] = raw
		ip := netip.AddrFrom4([4]byte{192, i, 2, 5})
		s.Relays = append(s.Relays, Relay{Identity: [20]byte{i}, Endpoint: netip.AddrPortFrom(ip, 9001), Descriptor: digest, Fast: true, Stable: true, V2Dir: true, Guard: i != 2, Bandwidth: 1, protocols: "Link=4 Relay=4 LinkAuth=3"})
	}
	sample := GuardSample{s.Relays[0].Identity}
	choose := func(random ...byte) (Path, error) {
		return s.pathTo(start, sample, 0, 3, docs, bytes.NewReader(random))
	}
	for ticket, want := range []byte{2, 3, 3} {
		path, err := choose(byte(ticket))
		if err != nil || path.hops[1].Identity[0] != want || path.hops[0].Identity[0] != 1 || path.hops[2].Identity[0] != 4 {
			t.Fatal(ticket, err)
		}
	}
	_, err = choose()
	if err != ErrGuards {
		t.Fatal("missing entropy")
	}
	s.Relays[1].Endpoint = s.Relays[0].Endpoint
	path, err := choose(0, 0)
	if err != nil || path.hops[1].Identity[0] != 3 {
		t.Fatal("related middle", err)
	}
	docs[s.Relays[2].Descriptor] = []byte("damaged")
	_, err = choose(0, 0)
	if err != ErrFormat {
		t.Fatal("corrupt middle")
	}
	_, err = s.PathTo(s.ValidUntil, sample, 0, 3, docs)
	if err != ErrTime {
		t.Fatal("expired snapshot")
	}
	s.weights.present = 7
	_, err = choose(0, 0)
	if err != ErrFormat {
		t.Fatal("incomplete weight set")
	}
}
