// Check Tor's published hs-ntor vectors from rend-spec/text-vectors.
// Negative cases use ephemeral keys and a separately selected relay.
package channel

import (
	"bytes"
	"crypto/ecdh"
	"testing"
)

func TestSEC001TorHSVector(t *testing.T) {
	o := Offer{
		Auth:          [32]byte(decode("34E171E4358E501BFF21ED907E96AC6BFEF697C779D040BBAF49ACC30FC5D21F")),
		Encryption:    [32]byte(decode("8E5127A40E83AABF6493E41F142B6EE3604B85A3961CD7E38D247239AFF71979")),
		Subcredential: [32]byte(decode("0085D26A9DEBA252263BF0231AEAC59B17CA11BAD8A218238AD6487CBAD68B57")),
	}
	client, err := ecdh.X25519().NewPrivateKey(decode("60B4D6BF5234DCF87A4E9D7487BDF3F4A69B6729835E825CA29089CFDDA1E341"))
	if err != nil {
		t.Fatal(err)
	}
	y := decode("8FBE0DB4D4A9C7FF46701E3E0EE7FD05CD28BE4F302460ADDEEC9E93354EE700")
	x := client.PublicKey().Bytes()
	xb, err := exchange(client, o.Encryption[:])
	if err != nil {
		t.Fatal(err)
	}
	xy, err := exchange(client, y)
	if err != nil {
		t.Fatal(err)
	}
	plain := decode("6BD364C12638DD5C3BE23D76ACA05B04E6CE932C0101000100200DE6130E4FCAC4EDDA24E21220CC3EADAE403EF6B7D11C8273AC71908DE565450300067F00000113890214F823C4F8CC085C792E0AEE0283FE00AD7520B37D0320728D5DF39B7B7077A0118A900FF4456C382F0041300ACF9C58E51C392795EF8700000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
	wire := decode("000000000000000000000000000000000000000002002034E171E4358E501BFF21ED907E96AC6BFEF697C779D040BBAF49ACC30FC5D21F00BF04348B46D09AED726F1D66C618FDEA1DE58E8CB8B89738D7356A0C59111D5DADBECCCB38E378304DCC179D3D9E437B452AF5702CED2CCFEC085BC02C4C175FA446525C1B9D5530563C362FDFFB802DAB8CD9EBC7A5EE17DA62E37DEEB0EB187FBB48C63298B0E83F391B7566F42ADC97C46BA7588278273A44CE96BC68FFDAE31EF5F0913B9A9C7E0F173DBC0BDDCD4ACB4C4600980A7DDD9EAEC6E7F3FA3FC37CD95E5B8BFB3E35717012B78B4930569F895CB349A07538E42309C993223AEA77EF8AEA64F25DDEE97DA623F1AEC0A47F150002150455845C385E5606E41A9A199E7111D54EF2D1A51B7554D8B3692D85AC587FB9E69DF990EFB776D8")
	if !bytes.Equal(o.encrypt(xb, x, plain), wire) {
		t.Fatal("introduction bytes differ")
	}
	seed, proof := o.confirm(xy, xb, x, y)
	if !bytes.Equal(seed[:], decode("4D0C72FE8AFF35559D95ECC18EB5A36883402B28CDFD48C8A530A5A3D7D578DB")) ||
		!bytes.Equal(proof[:], decode("4A92E8437B8424D5E5EC279245D5C72B25A0327ACF6DAF902079FCB643D8B208")) {
		t.Fatal("rendezvous vector mismatch")
	}
}

func TestSEC002Meeting(t *testing.T) {
	_, hops := endpoints(t, makeKey(t))
	rp := hops[2]
	rp.Rendezvous = true
	cookie := [20]byte{1}
	s, err := NewService(pub(makeKey(t)), [32]byte{3})
	if err != nil {
		t.Fatal(err)
	}
	m, raw, err := Introduce(s.Offer(), rp, cookie)
	if err != nil || len(raw) != 490 || bytes.Contains(raw, cookie[:]) {
		t.Fatal("client encoding", err)
	}
	wrong := rp
	wrong.Endpoint = hops[0].Endpoint
	_, _, err = s.Accept(raw, wrong)
	if err != ErrLink {
		t.Fatal("destination mismatch")
	}
	for _, index := range []int{0, 20, 23, 55, 56, 88, 455, 489} {
		bad := bytes.Clone(raw)
		bad[index] ^= 1
		_, k, err := s.Accept(bad, rp)
		if err != ErrLink || k != (sessionKeys{}) {
			t.Fatal("accepted altered introduction", index)
		}
	}
	for _, bad := range [][]byte{nil, raw[:245], append(bytes.Clone(raw), 0), append(bytes.Clone(raw[:56]), make([]byte, 434)...)} {
		_, _, err := s.Accept(bad, rp)
		if err != ErrLink {
			t.Fatal("invalid structure")
		}
	}
	changed := s.Offer()
	changed.Subcredential[0] ^= 1
	_, other, err := Introduce(changed, rp, cookie)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = s.Accept(other, rp)
	if err != ErrLink || len(s.seen) != 0 {
		t.Fatal("wrong descriptor period")
	}
	reply, k, err := s.Accept(raw, rp)
	if err != nil || [20]byte(reply[:]) != cookie || k == (sessionKeys{}) {
		t.Fatal("invalid service proof", err)
	}
	got, err := m.Finish(reply[20:])
	if err != nil || got != k {
		t.Fatal("key agreement failed")
	}
	_, _, err = s.Accept(raw, rp)
	if err != ErrLink {
		t.Fatal("replayed introduction")
	}
	_, err = m.Finish(reply[20:])
	if err != ErrLink {
		t.Fatal("replayed response")
	}
	for _, bad := range [][]byte{make([]byte, 64), reply[20:], nil} {
		client, _, err := Introduce(s.Offer(), rp, cookie)
		if err != nil {
			t.Fatal(err)
		}
		result, err := client.Finish(bad)
		if err != ErrLink || result != (sessionKeys{}) {
			t.Fatal("unmatched response")
		}
	}
}

func TestRES001MeetingLimits(t *testing.T) {
	_, err := NewService([32]byte{}, [32]byte{})
	if err != ErrLink {
		t.Fatal("missing service")
	}
	_, hops := endpoints(t, makeKey(t))
	rp := hops[2]
	s, err := NewService(pub(makeKey(t)), [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	cookie := [20]byte{9}
	_, _, err = Introduce(s.Offer(), rp, cookie)
	if err != ErrLink {
		t.Fatal("missing rendezvous support")
	}
	rp.Rendezvous = true
	bad := s.Offer()
	bad.Encryption = [32]byte{}
	_, _, err = Introduce(bad, rp, cookie)
	if err != ErrLink {
		t.Fatal("invalid encryption key")
	}
	_, raw, err := Introduce(s.Offer(), rp, cookie)
	if err != nil {
		t.Fatal(err)
	}
	for i := range maxIntroductions {
		s.seen[[32]byte{byte(i), byte(i >> 8)}] = true
	}
	_, _, err = s.Accept(raw, rp)
	if err != ErrLink || len(s.seen) != maxIntroductions {
		t.Fatal("replay limit")
	}
}
