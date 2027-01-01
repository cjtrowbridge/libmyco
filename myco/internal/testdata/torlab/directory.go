// Sign a microdescriptor consensus with a disposable authority.
// Disposable identities and in-memory links only. Never imported by shipping code.
package torlab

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

func SnapshotFixture(t *testing.T, hops []directory.Hop, check func(*testing.T, string, string, string, string, string)) (directory.Snapshot, map[[32]byte][]byte) {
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
		if len(hops) == 12 && i == 1 {
			flags = "Fast"
		}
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
		intro := "HSIntro=4-5 "
		if len(hops) == 12 && i != 2 && i != 3 {
			intro = ""
		}
		rend := "HSRend=2 "
		if len(hops) == 12 && i != 0 && i != 4 && i != 5 {
			rend = ""
		}
		doc += "s " + flags + " Running Stable V2Dir Valid\npr HSDir=2 " + intro + rend + "Link=4-5 LinkAuth=3 Relay=4\nw Bandwidth=1000\n"
	}
	doc += "directory-footer\nbandwidth-weights Wgg=10000 Wgd=0 Wmg=10000 Wmm=10000 Wmd=0 Wme=0\ndirectory-signature "
	signDoc := func(text string) string {
		digest := sha256.Sum256([]byte(text))
		return text + fmt.Sprintf("sha256 %s %X\n", fp, sha1.Sum(signingDER)) + sign(signer, digest[:])
	}
	refresh := signDoc(strings.Replace(doc, "valid-after "+stamp(-time.Minute), "valid-after "+stamp(-30*time.Second), 1))
	if len(hops) == 12 {
		previous := strings.Replace(doc, "valid-after "+now.Truncate(time.Hour).Format("2006-01-02 15:04:05"), "valid-after "+now.Truncate(time.Hour).Add(-time.Hour).Format("2006-01-02 15:04:05"), 1)
		hour := now.Truncate(time.Hour)
		previous = strings.Replace(previous, "fresh-until "+hour.Add(time.Hour).Format("2006-01-02 15:04:05"), "fresh-until "+hour.Format("2006-01-02 15:04:05"), 1)
		previous = strings.Replace(previous, "r Test0 ", strings.Repeat("x-test "+strings.Repeat("a", 1000)+"\n", 32)+"r Test0 ", 1)
		refresh = signDoc(previous)
	}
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
