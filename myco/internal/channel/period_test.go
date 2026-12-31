// Compare the standard period profile against an independent libsodium
// multiplication and Python hashlib subcredential for seed bytes 00..1f.
package channel

import (
	"crypto/ed25519"
	"testing"
	"time"
)

func TestSEC001Period(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	identity := ed25519.NewKeyFromSeed(seed)
	period, err := Derive(pub(identity), 20818)
	if err != nil || period.Blinded != [32]byte(decode("1d443e17184da713be372cbd34fb1d815adcc67a46370af22e36e86d7fb2e7c2")) ||
		period.Subcredential != [32]byte(decode("005854590847d41a0f4bd8d68fc7de3a0b14b6102fc5ce16e24c037bc9b6ad02")) {
		t.Fatal("independent derivation mismatch", err)
	}
	next, err := Derive(pub(identity), 20819)
	if err != nil || next.Subcredential == period.Subcredential || next.Blinded == period.Blinded {
		t.Fatal("period did not rotate")
	}
	signing := pub(makeKey(t))
	expires := time.Unix(500000*3600, 0)
	cert, err := certify(identity, 20818, signing, expires)
	if err != nil {
		t.Fatal(err)
	}
	live := expires.Add(-time.Second)
	got, ok := subject(cert, 8, period.Blinded, live)
	if !ok || got != signing {
		t.Fatal("certificate not bound")
	}
	_, ok = subject(cert, 8, next.Blinded, live)
	if ok {
		t.Fatal("wrong period")
	}
	_, ok = subject(cert, 8, period.Blinded, expires)
	if ok {
		t.Fatal("expired certificate")
	}
	cert[9] ^= 1
	_, ok = subject(cert, 8, period.Blinded, live)
	if ok {
		t.Fatal("substitution")
	}
	for _, bad := range [][32]byte{pub(identity), period.Blinded, {}, {1}} {
		_, err = certify(identity, 20818, bad, expires)
		if err != ErrLink {
			t.Fatal("invalid signer")
		}
	}
	_, err = Derive([32]byte{1}, 20818)
	if err != ErrLink {
		t.Fatal("identity point")
	}
	_, err = certify(identity, 20818, signing, time.Time{})
	if err != ErrLink {
		t.Fatal("invalid expiration")
	}
	identity[48] ^= 1
	_, err = certify(identity, 20818, signing, expires)
	if err != ErrLink {
		t.Fatal("inconsistent private record")
	}
}
