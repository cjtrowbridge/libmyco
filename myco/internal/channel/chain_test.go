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
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

func signedPath(t *testing.T, hops [3]directory.Hop) directory.Path {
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
	var raw [3][]byte
	encode := base64.RawStdEncoding.EncodeToString
	for i, h := range hops {
		raw[i] = []byte("onion-key\nntor-onion-key " + encode(h.Ntor[:]) + "\nid ed25519 " + encode(h.Ed25519[:]) + "\n")
		digest := sha256.Sum256(raw[i])
		doc += fmt.Sprintf("r Test%d %s %s %s %d 0\nm %s\n", i, encode(h.Identity[:]), stamp(0), h.Endpoint.Addr(), h.Endpoint.Port(), encode(digest[:]))
		doc += "s Fast Guard Running Stable V2Dir Valid\npr HSIntro=4-5 HSRend=2 Link=4-5 LinkAuth=3 Relay=4\nw Bandwidth=1000\n"
	}
	doc += "directory-footer\nbandwidth-weights Wgg=10000 Wgd=0\ndirectory-signature "
	digest := sha256.Sum256([]byte(doc))
	doc += fmt.Sprintf("sha256 %s %X\n", fp, sha1.Sum(signingDER)) + sign(signer, digest[:])
	s, err := directory.Authenticate([]byte(doc), []string{fp}, map[string][]byte{fp: []byte(cert)}, now, directory.Consensus{})
	if err != nil {
		t.Fatal(err)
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
