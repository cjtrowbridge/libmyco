// Exercise the chain from independent identity pins to descriptor hashes.
// The authorities are temporary, and the addresses are documentation ranges.
package directory

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
)

func newRSA(t *testing.T) *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func armor(kind string, value []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: value}))
}

func signedBlock(t *testing.T, key *rsa.PrivateKey, digest []byte, kind string) string {
	sig, err := rsa.SignPKCS1v15(nil, key, 0, digest)
	if err != nil {
		t.Fatal(err)
	}
	return armor(kind, sig)
}

func certificate(t *testing.T, root, key, cross *rsa.PrivateKey, kind string) (string, []byte) {
	der := x509.MarshalPKCS1PublicKey(&root.PublicKey)
	fingerprint := sha1.Sum(der)
	id := fmt.Sprintf("%X", fingerprint)
	text := "dir-key-certificate-version 3\ndir-address 192.0.2.1:80\n" +
		"fingerprint " + id + "\ndir-key-published 2026-12-30 00:00:00\n" +
		"dir-key-expires 2027-01-01 00:00:00\ndir-identity-key\n" +
		armor("RSA PUBLIC KEY", der) + "dir-signing-key\n" +
		armor("RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(&key.PublicKey)) +
		"dir-key-crosscert\n" + signedBlock(t, cross, fingerprint[:], kind) +
		"dir-key-certification\n"
	digest := sha1.Sum([]byte(text))
	return id, []byte(text + signedBlock(t, root, digest[:], "SIGNATURE"))
}

func TestSEC001Certificate(t *testing.T) {
	root, key, other := newRSA(t), newRSA(t), newRSA(t)
	id, cert := certificate(t, root, key, key, "ID SIGNATURE")
	a, err := certified(id, cert)
	if err != nil || !a.SigningKey.Equal(&key.PublicKey) {
		t.Fatal("binding failed", err)
	}
	_, badCross := certificate(t, root, key, other, "ID SIGNATURE")
	_, same := certificate(t, root, root, root, "SIGNATURE")
	text := string(cert)
	for label, bad := range map[string]string{
		"malformed":       text[5:],
		"wrong signer":    string(badCross),
		"same key":        string(same),
		"bad date":        strings.Replace(text, "2027", "xxxx", 1),
		"changed date":    strings.Replace(text, "2027", "2028", 1),
		"bad fingerprint": strings.Replace(text, id, strings.Repeat("F", 40), 1),
		"structural":      strings.Replace(text, "dir-identity-key", "directory-footer", 1),
		"unexpected":      strings.Replace(text, "dir-address", "vote-status", 1),
		"duplicate":       strings.Replace(text, "dir-address", "dir-address x\ndir-address", 1),
		"trailing":        text + "extra\n",
		"broken object":   strings.Replace(text, "BEGIN RSA", "BEGIN BAD", 1),
		"truncated":       strings.Split(text, "dir-key-certification")[0],
		"skip block":      strings.Replace(text, "-----BEGIN RSA", "-----BEGIN RSA PUBLIC KEY-----\n-----BEGIN RSA", 1),
	} {
		got, err := certified(id, []byte(bad))
		if err != ErrRoster || got.SigningKey != nil {
			t.Error(label, err)
		}
	}
}

const descriptor = "onion-key\nsynthetic\n"

func reference(value byte) string {
	id := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{value}, 20))
	digest := sha256.Sum256([]byte(descriptor))
	return "r Example " + id + " 2038-01-01 00:00:00 192.0.2.7 9001 0\nm " +
		base64.RawStdEncoding.EncodeToString(digest[:]) + "\ns Fast Guard Running Stable Valid\n"
}

func TestNET001AuthenticatedRelays(t *testing.T) {
	root, key, next := newRSA(t), newRSA(t), newRSA(t)
	id, cert := certificate(t, root, key, key, "SIGNATURE")
	_, rotated := certificate(t, root, next, next, "ID SIGNATURE")
	trusted := []string{id}
	certs := map[string][]byte{id: cert}
	unsigned := strings.Replace(body, "directory-footer", reference(1)+reference(2)+"directory-footer", 1)
	doc := []byte(unsigned + sign(t, unsigned, id, key))
	result, err := Authenticate(doc, trusted, certs, start, Consensus{})
	if err != nil || len(result.Relays) != 2 {
		t.Fatal("expected two authenticated references", err)
	}
	r := result.Relays[0]
	if !r.Valid || !r.Guard || !r.Running || !r.Stable || !r.Fast || r.Endpoint.String() != "192.0.2.7:9001" {
		t.Fatal("wrong relay details")
	}
	if !r.Matches([]byte(descriptor)) || r.Matches([]byte(descriptor+"x")) || r.Matches(nil) {
		t.Fatal("wrong descriptor binding")
	}
	check := func(label string, doc []byte, ids []string, certs map[string][]byte, want error) {
		t.Helper()
		got, err := Authenticate(doc, ids, certs, start, Consensus{})
		if err != want || err != nil && (len(got.Relays) != 0 || got.Consensus != (Consensus{})) {
			t.Error(label, err)
		}
	}
	check("empty", doc, nil, certs, ErrRoster)
	check("missing seat", doc, append(trusted, strings.Repeat("1", 40)), certs, ErrQuorum)
	check("bad cert", doc, trusted, map[string][]byte{id: nil}, ErrRoster)
	broken := strings.Replace(unsigned, "9001", "70000", 1)
	check("signed malformed port", []byte(broken+sign(t, broken, id, key)), trusted, certs, ErrFormat)
	check("no relays", []byte(body+sign(t, body, id, key)), trusted, certs, ErrFormat)
	check("tampered", bytes.Replace(doc, []byte("9001"), []byte("9002"), 1), trusted, certs, ErrQuorum)
	certs[id] = rotated
	check("rotated", doc, trusted, certs, ErrQuorum)
	check("new key", []byte(unsigned+sign(t, unsigned, id, next)), trusted, certs, nil)
}

func TestRES001RelayBounds(t *testing.T) {
	one := reference(1)
	for _, entry := range []string{
		"m abc\n", "s Guard\n", one + one, reference(2) + one,
		"r truncated\n", one + "s Reject\n", one + "m bad\n",
		strings.Replace(one, "192.0.2.7", "127.0.0.1", 1),
		strings.Replace(one, "9001", "70000", 1),
		strings.Replace(one, "9001 0", "9001 -1", 1),
		strings.Replace(one, "m ", "m x", 1),
		strings.Replace(one, "s Fast", "x Fast", 1),
	} {
		text := strings.Replace(body, "directory-footer", entry+"directory-footer", 1)
		got, err := parseRelays([]byte(text))
		if err != ErrFormat || len(got) != 0 {
			t.Fatal("accepted invalid relay", entry)
		}
	}
	// Exercise the limit using increasing, distinct identities.
	var text strings.Builder
	text.WriteString("valid-until x\n")
	for i := range maxRelays + 1 {
		var id [20]byte
		id[0] = byte(i >> 8)
		id[1] = byte(i)
		text.WriteString(strings.Replace(one, strings.Fields(one)[2], base64.RawStdEncoding.EncodeToString(id[:]), 1))
	}
	text.WriteString("directory-footer\n")
	_, err := parseRelays([]byte(text.String()))
	if err != ErrFormat {
		t.Fatal("unbounded relay count")
	}
}

func TestSEC001CertificateBundle(t *testing.T) {
	key := newRSA(t)
	id, doc := certificate(t, newRSA(t), key, key, "ID SIGNATURE")
	unknown := strings.Repeat("A", 40)
	other := bytes.Replace(doc, []byte(id), []byte(unknown), 1)
	pins := []string{id}
	got, err := CertificateBundle(append(bytes.Clone(other), doc...), pins)
	if err != nil || len(got) != 1 || !bytes.Equal(got[id], doc) {
		t.Fatal("unexpected roster", err)
	}
	for _, raw := range [][]byte{nil, other, doc[1:], doc[:len(doc)-1], append(bytes.Clone(doc), doc...), make([]byte, maxSignatures*maxCertificate+1)} {
		result, err := CertificateBundle(raw, pins)
		if err != ErrRoster || result != nil {
			t.Fatal("bad bundle accepted")
		}
	}
}
