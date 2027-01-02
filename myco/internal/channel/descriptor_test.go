// Test descriptor signature, revision, period and two authenticated layers.
// The independent inner-layer fixture uses Python hashlib and cryptography.
package channel

import (
	"bytes"
	"testing"
	"time"
)

func TestSEC001Layer(t *testing.T) {
	var period Period
	for i := range 32 {
		period.Blinded[i] = byte(i)
		period.Subcredential[i] = byte(i + 32)
	}
	fixture := decode("000102030405060708090a0b0c0d0e0ff1e6a38aff238175ac4c8663e0267b9c946442e5132a787b11f56a43a4af50483cc1f00f8c0cfb006fdcb597ea01329f2d")
	plain, err := period.readLayer(9999999999, innerLabel, fixture)
	if err != nil || string(plain) != "public test layer" {
		t.Fatal("fixture mismatch", err)
	}
	for i := range fixture {
		bad := bytes.Clone(fixture)
		bad[i] ^= 1
		got, err := period.readLayer(9999999999, innerLabel, bad)
		if err != ErrLink || got != nil {
			t.Fatal("accepted altered layer", i)
		}
	}
	_, err = period.wrap(1, make([]byte, paddedSize))
	if err != ErrLink {
		t.Fatal("unbounded descriptor")
	}
	good, err := period.wrap(1, plain)
	if err != nil {
		t.Fatal(err)
	}
	value, err := period.unwrap(1, good)
	if err != nil || !bytes.Equal(value, plain) {
		t.Fatal(err)
	}
	data, err := period.readLayer(1, outerLabel, good)
	if err != nil {
		t.Fatal(err)
	}
	compact := bytes.TrimRight(data, "\x00\n")
	large := append(bytes.Clone(compact), make([]byte, 2*paddedSize-len(compact))...)
	value, err = period.unwrap(1, period.sealLayer(1, outerLabel, large))
	if err != nil || !bytes.Equal(value, plain) {
		t.Fatal("larger envelope", err)
	}
	for _, pair := range [][2]string{{"encrypted\n", "bad-layer\n"}, {"x25519", "x25518"}, {"desc-auth-ephemeral-key ", "desc-auth-ephemeral-key !"}, {"auth-client ", "auth-client !"}, {"auth-client ", "client "}, {"-----END MESSAGE-----\n", "-----END MESSAGE-----\nx"}} {
		bad := bytes.Replace(data, []byte(pair[0]), []byte(pair[1]), 1)
		bad = append(bad, make([]byte, max(0, paddedSize-len(bad)))...)
		_, err = period.unwrap(1, period.sealLayer(1, outerLabel, bad[:paddedSize]))
		if err != ErrLink {
			t.Fatal("invalid outer fields", pair)
		}
	}
	_, err = period.unwrap(1, nil)
	if err != ErrLink {
		t.Fatal("short envelope")
	}
}

func TestNET001Descriptor(t *testing.T) {
	key := makeKey(t)
	p, err := Derive(pub(key), 20818)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(pub(makeKey(t)), p.Subcredential)
	if err != nil {
		t.Fatal(err)
	}
	_, hops := endpoints(t, makeKey(t))
	hop := hops[2]
	hop.Introduction = true
	now := time.Unix(500000*3600, 0)
	rev := ^uint64(0)
	raw, err := svc.Descriptor(key, 20818, rev, hop, now)
	if err != nil {
		t.Fatal(err)
	}
	lower := rev - 1
	got, seq, err := p.ReadDescriptor(raw, &lower, hop, now)
	if err != nil || got != svc.Offer() || seq != rev || bytes.Contains(raw, hop.Ed25519[:]) {
		t.Fatal("descriptor handoff", err)
	}
	check := func(p Period, doc []byte, prev *uint64, when time.Time) {
		t.Helper()
		got, n, err := p.ReadDescriptor(doc, prev, hop, when)
		if err != ErrLink || n != 0 || got != (Offer{}) {
			t.Fatal("invalid descriptor accepted")
		}
	}
	check(p, raw, &rev, now)
	check(p, raw, nil, now.Add(4*time.Hour))
	check(Period{}, raw, nil, now)
	check(p, make([]byte, 50001), nil, now)
	check(p, append(bytes.Clone(raw), 0), nil, now)
	changed := p
	changed.Subcredential[0] ^= 1
	check(changed, raw, nil, now)
	for _, i := range []int{0, 90, 500, len(raw) - 2} {
		altered := bytes.Clone(raw)
		altered[i] ^= 1
		check(p, altered, nil, now)
	}
	hop.Identity[0] ^= 1
	check(p, raw, nil, now)
	_, err = svc.Descriptor(key, 20819, 1, hop, now)
	if err != ErrLink {
		t.Fatal("wrong service period")
	}
	_, err = svc.Descriptor(key[:1], 20818, 1, hop, now)
	if err != ErrLink {
		t.Fatal("invalid identity")
	}
	key[0] ^= 1
	_, err = svc.Descriptor(key, 20818, 1, hop, now)
	if err != ErrLink {
		t.Fatal("key substitution")
	}
	signing := makeKey(t)
	data := svc.inner(signing, now.Add(time.Hour), hop)
	modified := bytes.Clone(data)
	index := bytes.Index(modified, []byte("enc-key ntor ")) + len("enc-key ntor ")
	if modified[index] == 65 {
		modified[index] = 66
	} else {
		modified[index] = 65
	}
	_, err = p.readInner(modified, pub(signing), hop, now)
	if err != ErrLink {
		t.Fatal("uncertified encryption key")
	}
	for _, pair := range [][2]string{{"auth-key\n", "auth-key\nx"}, {"enc-key ntor ", "key ntor "}, {"enc-key ntor ", "enc-key ntor AA"}} {
		bad := bytes.Replace(data, []byte(pair[0]), []byte(pair[1]), 1)
		_, err = p.readInner(bad, pub(signing), hop, now)
		if err != ErrLink {
			t.Fatal("invalid inner fields")
		}
	}
}
