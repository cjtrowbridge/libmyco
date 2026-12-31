// Validate a synthetic signed chain through descriptor key extraction.
// Exercise key substitution, method-specific compatibility and resource limits.
package directory

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
)

func encoded(data []byte) string {
	return base64.RawStdEncoding.EncodeToString(data)
}

func TestNET001DescriptorBinding(t *testing.T) {
	ntor, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("onion-key\nntor-onion-key " + encoded(ntor.PublicKey().Bytes()) + "\nfamily-ids alpha beta\np reject 1-65535\nid ed25519 " + encoded(ed) + "\n")
	hash := sha256.Sum256(raw)
	old := sha256.Sum256([]byte(descriptor))
	entry := strings.Replace(reference(1), encoded(old[:]), encoded(hash[:]), 1)
	entry = strings.Replace(entry, "Stable Valid", "Stable V2Dir Valid", 1)
	other := strings.Replace(reference(2), "Stable Valid", "NoEdConsensus Stable V2Dir Valid", 1)
	unsigned := strings.Replace(body, "method 33", "method 37", 1)
	unsigned = strings.Replace(unsigned, "directory-footer", entry+other+"directory-footer", 1)
	root, key := newRSA(t), newRSA(t)
	id, cert := certificate(t, root, key, key, "SIGNATURE")
	snapshot, err := Authenticate([]byte(unsigned+sign(t, unsigned, id, key)), []string{id}, map[string][]byte{id: cert}, start, Consensus{})
	if err != nil || !snapshot.Relays[0].GuardFlags() || snapshot.Relays[1].GuardFlags() {
		t.Fatal("flag check", err)
	}
	k, err := snapshot.Keys(0, raw, start)
	if err != nil || k.Ed25519 != [32]byte(ed) || k.Ntor != [32]byte(ntor.PublicKey().Bytes()) || len(k.FamilyIDs) != 2 {
		t.Fatal("wrong authenticated material", err)
	}
	_, err = snapshot.Keys(0, raw, snapshot.ValidUntil)
	if err != ErrTime {
		t.Fatal("expired")
	}
	for _, index := range []int{-1, 1, 2} {
		_, err = snapshot.Keys(index, []byte(descriptor), start)
		if err != ErrFormat {
			t.Fatal("unsupported identity", index)
		}
	}
	raw[0] = 'x'
	_, err = snapshot.Keys(0, raw, start)
	if err != ErrFormat {
		t.Fatal("modified descriptor")
	}
}

func TestSEC001DescriptorFields(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	obsolete := armor("RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(&key.PublicKey))
	identity := [20]byte{7}
	intro := "onion-key\n"
	ntor := "ntor-onion-key " + encoded(bytes.Repeat([]byte{1}, 32)) + "\n"
	ed := "id ed25519 " + encoded(bytes.Repeat([]byte{2}, 32)) + "\n"
	named := "id rsa1024 " + encoded(identity[:]) + "\n"
	complete := intro + obsolete + ntor + "family alpha bravo\nfamily-ids charlie\np accept 80,443\np6 reject 1-65535\n" + named + ed + "id future custom\n"
	k, err := extractKeys([]byte(complete), 35, identity)
	if err != nil || len(k.Family) != 2 || len(k.FamilyIDs) != 1 {
		t.Fatal("supported profile", err)
	}
	for _, bad := range []string{
		"", intro + ntor + ed[:len(ed)-1], intro + ntor + "\n" + ed, intro + ntor + "unknown\n" + ed,
		intro + ed, intro + ntor, intro + ntor + ntor + ed, intro + ntor + ed + ed,
		intro + ntor + "id ed25519 invalid\n", intro + ntor + "id rsa1024 wrong\n" + ed,
		intro + ntor + "family b a\n" + ed, intro + ntor + "family-ids repeat repeat\n" + ed,
		intro + ntor + "p accept 0\n" + ed, intro + ntor + "p accept 80-20\n" + ed,
		intro + ntor + "p deny 80\n" + ed, intro + ntor + "p accept 80\np reject 1\n" + ed,
		intro + ntor + "p reject 80\r\n" + ed, intro + ntor + strings.Repeat("a", maxLine) + "\n" + ed,
		intro + "-----BEGIN INVALID-----\n" + ntor + ed,
	} {
		got, err := extractKeys([]byte(bad), 36, identity)
		if err != ErrFormat || got.Ntor != [32]byte{} {
			t.Fatal("accepted bad descriptor", len(bad))
		}
	}
	for _, method := range []int{32, 33, 34, 35, 38, 39} {
		_, err := extractKeys([]byte(intro+ntor+ed), method, identity)
		if err != ErrFormat {
			t.Fatal("accepted wrong method", method)
		}
	}
	for _, field := range []string{"", "consensus-method abc\n", "consensus-method 33\nconsensus-method 37\n", "consensus-method 39\n"} {
		_, err := parseTimes([]byte(strings.Replace(body, "consensus-method 33\n", field, 1)))
		if err != ErrFormat {
			t.Fatal("bad method")
		}
	}
}
