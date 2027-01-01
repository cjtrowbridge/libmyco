// Build a complete synthetic input from a pinned authority to the client link.
// Keys and certificates exist only for this isolated test.
package channel

import (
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
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

func signedPath(t *testing.T, hops [3]directory.Hop) directory.Path {
	s, docs := signedSnapshot(t, hops[:])
	now := time.Now()
	var raw [3][]byte
	for i := range raw {
		raw[i] = docs[s.Relays[i].Descriptor]
	}
	sample, err := s.InitialGuards(now)
	if err != nil {
		t.Fatal(err)
	}
	path, err := s.StablePath(now, sample, [3]int{0, 1, 2}, raw)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func signedSnapshot(t *testing.T, hops []directory.Hop) (directory.Snapshot, map[[32]byte][]byte) {
	return snapshotFixture(t, hops, nil)
}

func snapshotFixture(t *testing.T, hops []directory.Hop, check func(*testing.T, string, string, string, string, string)) (directory.Snapshot, map[[32]byte][]byte) {
	t.Helper()
	key := func() *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	sign := func(k *rsa.PrivateKey, digest []byte) string {
		raw, err := rsa.SignPKCS1v15(nil, k, 0, digest)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "SIGNATURE", Bytes: raw}))
	}
	armor := func(der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der}))
	}
	root, signer := key(), key()
	idDER := x509.MarshalPKCS1PublicKey(&root.PublicKey)
	signingDER := x509.MarshalPKCS1PublicKey(&signer.PublicKey)
	id := sha1.Sum(idDER)
	fp := fmt.Sprintf("%X", id)
	now := time.Now().UTC()
	stamp := func(delta time.Duration) string {
		return now.Add(delta).Format("2006-01-02 15:04:05")
	}
	cert := "dir-key-certificate-version 3\nfingerprint " + fp + "\ndir-key-published " + stamp(-2*time.Hour) + "\ndir-key-expires " + stamp(3*time.Hour) + "\n"
	cert += "dir-identity-key\n" + armor(idDER) + "dir-signing-key\n" + armor(signingDER)
	cert += "dir-key-crosscert\n" + sign(signer, id[:]) + "dir-key-certification\n"
	cd := sha1.Sum([]byte(cert))
	cert += sign(root, cd[:])
	doc := "network-status-version 3 microdesc\nvote-status consensus\nconsensus-method 37\nvalid-after " + stamp(-time.Minute) + "\nfresh-until " + stamp(time.Hour) + "\nvalid-until " + stamp(2*time.Hour) + "\n"
	docs := map[[32]byte][]byte{}
	if len(hops) > 3 {
		doc = strings.Replace(doc, stamp(-time.Minute), now.Truncate(time.Hour).Format("2006-01-02 15:04:05"), 1)
		doc = strings.Replace(doc, stamp(time.Hour), now.Truncate(time.Hour).Add(time.Hour).Format("2006-01-02 15:04:05"), 1)
		doc += "shared-rand-previous-value 8 " + base64.StdEncoding.EncodeToString(idDER[:32]) + "\nshared-rand-current-value 8 " + base64.StdEncoding.EncodeToString(signingDER[:32]) + "\n"
	}
	encode := base64.RawStdEncoding.EncodeToString
	for i, h := range hops {
		raw := []byte("onion-key\nntor-onion-key " + encode(h.Ntor[:]) + "\nid ed25519 " + encode(h.Ed25519[:]) + "\n")
		flags := "Fast Guard"
		if h.IPFSClient || h.ToxClient {
			flags = "Exit Fast Guard"
			raw = []byte(strings.Replace(string(raw), "id ed25519", "p accept 4001,33445\nid ed25519", 1))
		}
		digest := sha256.Sum256(raw)
		docs[digest] = raw
		doc += fmt.Sprintf("r Test%d %s %s %s %d 0\nm %s\n", i, encode(h.Identity[:]), stamp(0), h.Endpoint.Addr(), h.Endpoint.Port(), encode(digest[:]))
		if h.HSDir || len(hops) == 3 {
			flags += " HSDir"
		}
		doc += "s " + flags + " Running Stable V2Dir Valid\npr HSDir=2 HSIntro=4-5 HSRend=2 Link=4-5 LinkAuth=3 Relay=4\nw Bandwidth=1000\n"
	}
	doc += "directory-footer\nbandwidth-weights Wgg=10000 Wgd=0 Wmg=10000 Wmm=10000 Wmd=0 Wme=0\ndirectory-signature "
	signDoc := func(text string) string {
		digest := sha256.Sum256([]byte(text))
		return text + fmt.Sprintf("sha256 %s %X\n", fp, sha1.Sum(signingDER)) + sign(signer, digest[:])
	}
	refresh := signDoc(strings.Replace(doc, "valid-after "+stamp(-time.Minute), "valid-after "+stamp(-30*time.Second), 1))
	absent := signDoc(strings.ReplaceAll(doc, "Fast Guard", "Fast"))
	doc = signDoc(doc)
	if check != nil {
		check(t, fp, cert, doc, refresh, absent)
	}
	s, err := directory.Authenticate([]byte(doc), []string{fp}, map[string][]byte{fp: []byte(cert)}, now, directory.Consensus{})
	if err != nil {
		t.Fatal(err)
	}
	return s, docs
}

func CheckpointFixture(t *testing.T, check func(*testing.T, string, string, string, string, string)) {
	_, hops := endpoints(t, makeKey(t))
	snapshotFixture(t, hops[:], check)
}
