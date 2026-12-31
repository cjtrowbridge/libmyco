// Exercise guard sampling with synthetic signed weights and deterministic draws.
// Never infer path safety from a usable first-hop candidate.
package directory

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

func weighted(id byte, flags string) string {
	return strings.Replace(reference(id), "Stable Valid", "Stable Valid V2Dir "+flags, 1) + "w Bandwidth=1\n"
}

func TestNET001GuardWeights(t *testing.T) {
	root, key := newRSA(t), newRSA(t)
	id, cert := certificate(t, root, key, key, "SIGNATURE")
	verify := func(text string) (Snapshot, error) {
		return Authenticate([]byte(text+sign(t, text, id, key)), []string{id}, map[string][]byte{id: cert}, start, Consensus{})
	}
	entries := weighted(1, "Exit") + weighted(2, "BadExit Exit") + weighted(3, "MiddleOnly") + weighted(4, "NoEdConsensus")
	unsigned := strings.Replace(body, "directory-footer", entries+"directory-footer\nbandwidth-weights Wgd=1 Wgg=2 Wmm=3", 1)
	s, err := verify(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	for draw, want := range []byte{1, 2, 2} {
		sample, err := s.sample(start, bytes.NewReader([]byte{byte(draw), 0, 0}))
		if err != nil || len(sample) != 2 || sample[0][0] != want || sample[0] == sample[1] {
			t.Fatal("incorrect draw", draw, sample, err)
		}
	}
	_, err = verify(strings.Replace(unsigned, "Wgg=2", "Wgg=10001", 1))
	if err != ErrFormat {
		t.Fatal("malformed signed weights")
	}
	_, err = s.sample(start, bytes.NewReader(nil))
	if err != ErrGuards {
		t.Fatal("failed randomness")
	}
	_, err = s.InitialGuards(s.ValidUntil)
	if err != ErrTime {
		t.Fatal(err)
	}
	sample := GuardSample{s.Relays[1].Identity, s.Relays[0].Identity}
	listed, err := s.Listed(start, sample)
	if err != nil || !slices.Equal(listed, []int{1, 0}) {
		t.Fatal(listed, err)
	}
	s.Relays[1].Guard = false
	listed, err = s.Listed(start, sample)
	if err != nil || !slices.Equal(listed, []int{0}) || len(sample) != 2 {
		t.Fatal("sample rewritten")
	}
	_, err = s.Listed(s.ValidUntil, sample)
	if err != ErrTime {
		t.Fatal(err)
	}
	s.Relays[0].Guard = false
	for _, bad := range []GuardSample{sample, make(GuardSample, 21), {sample[0], sample[0]}} {
		_, err = s.Listed(start, bad)
		if err != ErrGuards {
			t.Fatal("invalid sample")
		}
	}
	_, err = s.InitialGuards(start)
	if err != ErrGuards {
		t.Fatal("unexpected fallback")
	}
}

func TestRES001SampleLimits(t *testing.T) {
	text := "valid-until x\n"
	for i := range 40 {
		text += weighted(byte(i+1), "Fast")
	}
	relays, err := parseRelays([]byte(text + "directory-footer\n"))
	if err != nil {
		t.Fatal(err)
	}
	s := Snapshot{Consensus: Consensus{ValidAfter: start, ValidUntil: start.Add(1)}, Relays: relays, weights: guardWeights{single: 10000}}
	sample, err := s.InitialGuards(start)
	if err != nil || len(sample) != initialSample {
		t.Fatal("wrong sample size", err)
	}
	_, err = s.Listed(start, sample)
	if err != nil {
		t.Fatal("duplicate samples", err)
	}
	for _, bad := range []string{"w Bandwidth=0\n", weighted(1, "Fast") + "w Bandwidth=2\n", reference(1) + "w foo=1\n", reference(1) + "w Bandwidth=1 Bandwidth=2\n"} {
		_, err := parseRelays([]byte("valid-until x\n" + bad + "directory-footer\n"))
		if err != ErrFormat {
			t.Fatal("ambiguous bandwidth")
		}
	}
	footer := "directory-footer\n"
	weights := "bandwidth-weights Wgg=2 Wgd=3\n"
	for _, bad := range []string{weights + footer, footer + weights + weights, footer + "bandwidth-weights Wgg=2\n", footer + "bandwidth-weights Wgd=0 Wgd=4 Wgg=1\n", "params bwweightscale=5\n" + footer + weights} {
		_, err := readWeights([]byte(bad))
		if err != ErrFormat {
			t.Fatal("accepted malformed weights")
		}
	}
	_, err = readWeights([]byte("params bwweightscale=10000\n" + footer + weights))
	if err != nil {
		t.Fatal(err)
	}
}
