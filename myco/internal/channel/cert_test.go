// Sign disposable responder certificates and exercise the client verifier.
// Include signed malformed extensions as well as byte-level substitutions.
package channel

import (
	"bytes"
	"crypto/sha256"
	"testing"
	"time"
)

func TestSEC001Chain(t *testing.T) {
	master, key := makeKey(t), makeKey(t)
	leaf := []byte("synthetic TLS certificate")
	digest := sha256.Sum256(leaf)
	expiry := time.Unix(3600*500000, 0)
	now := expiry.Add(-time.Second)
	ext := extension(master)
	signing := signCert(master, 4, 1, pub(key), expiry, ext)
	link := signCert(key, 5, 3, digest, expiry, extension(key))
	valid := chain(signing, link)
	legacy := signCert(key, 5, 1, digest, expiry, []byte{0, 0, 7, 0})
	if !authentic(append(valid, 0), pub(master), leaf, now) || !authentic(chain(signing, legacy), pub(master), leaf, now) {
		t.Fatal("valid chain rejected")
	}
	if authentic(valid, pub(master), leaf, expiry) || authentic(valid, pub(master), nil, now) || authentic(valid, pub(master), []byte("other"), now) || authentic(valid, pub(key), leaf, now) {
		t.Fatal("mismatched binding")
	}
	for i := range valid {
		if authentic(valid[:i], pub(master), leaf, now) {
			t.Fatal("truncated", i)
		}
	}
	duplicate := bytes.Clone(valid)
	duplicate[3+len(signing)+1] = 4
	corrupt := bytes.Clone(valid)
	corrupt[len(corrupt)-1] ^= 1
	for _, bad := range [][]byte{
		duplicate, corrupt, chain(nil, link), chain(signing, signCert(key, 5, 2, digest, expiry)),
		chain(signing, signCert(key, 5, 3, digest, expiry, []byte{0, 0, 99, 1})),
		chain(signCert(master, 4, 1, pub(master), expiry, ext), link),
		chain(signCert(master, 4, 1, pub(key), expiry), link),
		chain(signCert(master, 4, 1, pub(key), expiry, ext, ext), link),
		chain(signCert(master, 4, 1, pub(key), expiry, extension(key)), link),
		chain(signCert(master, 4, 1, pub(key), expiry, []byte{0}), link),
		chain(signCert(master, 4, 1, pub(key), expiry, []byte{0, 255, 4, 1}), link),
	} {
		if authentic(bad, pub(master), leaf, now) {
			t.Fatal("invalid certificate accepted")
		}
	}
}
