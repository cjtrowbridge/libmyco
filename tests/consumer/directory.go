// Build disposable one-authority documents with no network access.
// Exercise durable directory acceptance through the installed package API.
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"time"

	"github.com/cjtrowbridge/libmyco/myco"
)

func directoryFixture(now time.Time) myco.TorDirectory {
	master, err := rsa.GenerateKey(rand.Reader, 2048)
	check(err)
	online, err := rsa.GenerateKey(rand.Reader, 2048)
	check(err)
	sign := func(k *rsa.PrivateKey, d []byte) string {
		sig, err := rsa.SignPKCS1v15(nil, k, 0, d)
		check(err)
		return string(pem.EncodeToMemory(&pem.Block{Type: "SIGNATURE", Bytes: sig}))
	}
	idDER := x509.MarshalPKCS1PublicKey(&master.PublicKey)
	keyDER := x509.MarshalPKCS1PublicKey(&online.PublicKey)
	fingerprint := sha1.Sum(idDER)
	pin := fmt.Sprintf("%X", fingerprint)
	date := func(delta time.Duration) string {
		return now.Add(delta).UTC().Format("2006-01-02 15:04:05")
	}
	cert := "dir-key-certificate-version 3\nfingerprint " + pin + "\ndir-key-published " + date(-2*time.Hour) + "\ndir-key-expires " + date(3*time.Hour) + "\n"
	cert += "dir-identity-key\n" + string(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: idDER}))
	cert += "dir-signing-key\n" + string(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: keyDER}))
	cert += "dir-key-crosscert\n" + sign(online, fingerprint[:]) + "dir-key-certification\n"
	digest := sha1.Sum([]byte(cert))
	cert += sign(master, digest[:])
	doc := "network-status-version 3 microdesc\nvote-status consensus\nconsensus-method 37\nvalid-after " + date(-time.Hour) + "\nfresh-until " + date(time.Hour) + "\nvalid-until " + date(2*time.Hour) + "\n"
	relay := sha1.Sum([]byte("test-only relay"))
	descriptor := sha256.Sum256([]byte("synthetic"))
	doc += "r Local " + base64.RawStdEncoding.EncodeToString(relay[:]) + " " + date(0) + " 192.0.2.17 9001 0\nm " + base64.RawStdEncoding.EncodeToString(descriptor[:]) + "\n"
	doc += "s Fast Guard Running Stable V2Dir Valid\nw Bandwidth=1\ndirectory-footer\nbandwidth-weights Wgd=0 Wgg=10000\ndirectory-signature "
	hash := sha256.Sum256([]byte(doc))
	doc += fmt.Sprintf("sha256 %s %X\n", pin, sha1.Sum(keyDER)) + sign(online, hash[:])
	return myco.TorDirectory{Authorities: []string{pin}, Certificates: map[string][]byte{pin: []byte(cert)}, Consensus: []byte(doc)}
}

func directoryCheckpoint() {
	ctx := context.Background()
	dir, err := os.MkdirTemp("", "libmyco-directory-")
	check(err)
	defer os.RemoveAll(dir)
	cfg := myco.Config{DataDir: dir}
	n, err := myco.Open(ctx, cfg)
	check(err)
	defer n.Close()
	key := make([]byte, 32)
	rand.Read(key)
	fixture := directoryFixture(time.Now())
	first, err := n.InitializeTorDirectory(ctx, key, fixture)
	check(err)
	check(n.Close())
	again, err := myco.Open(ctx, cfg)
	check(err)
	defer again.Close()
	fixture.Consensus[0] ^= 1
	_, err = again.RefreshTorDirectory(ctx, key, fixture)
	if err != myco.ErrDirectory {
		panic("accepted damaged directory")
	}
	fixture.Consensus[0] ^= 1
	current, err := again.RefreshTorDirectory(ctx, key, fixture)
	check(err)
	if first != current {
		panic("changed directory")
	}
}
