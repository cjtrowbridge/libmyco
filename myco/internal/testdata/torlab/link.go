// Issue test certificates and simulate a Tor TLS responder.
// Disposable identities and in-memory links only. Never imported by shipping code.
package torlab

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

var ErrLink = errors.New("torlab: bad transcript")

const (
	versions  = 7
	netinfo   = 8
	certs     = 129
	challenge = 130
	padding   = 128
)

func MakeKey(t *testing.T) ed25519.PrivateKey {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func Pub(key ed25519.PrivateKey) [32]byte {
	return [32]byte(key[32:])
}

func SignCert(key ed25519.PrivateKey, kind, typ byte, value [32]byte, expires time.Time, extensions ...[]byte) []byte {
	data := binary.BigEndian.AppendUint32([]byte{1, kind}, uint32(expires.Unix()/3600))
	data = append(data, typ)
	data = append(data, value[:]...)
	data = append(data, byte(len(extensions)))
	for _, ext := range extensions {
		data = append(data, ext...)
	}
	return append(data, ed25519.Sign(key, data)...)
}

func Extension(key ed25519.PrivateKey) []byte {
	return append([]byte{0, 32, 4, 0}, key[32:]...)
}

func Chain(signing, link []byte) []byte {
	data := binary.BigEndian.AppendUint16([]byte{2, 4}, uint16(len(signing)))
	data = append(data, signing...)
	data = binary.BigEndian.AppendUint16(append(data, 5), uint16(len(link)))
	return append(data, link...)
}

func Proof(t *testing.T, master ed25519.PrivateKey, leaf []byte) []byte {
	key := MakeKey(t)
	expires := time.Now().Add(2 * time.Hour)
	signing := SignCert(master, 4, 1, Pub(key), expires, Extension(master))
	link := SignCert(key, 5, 3, sha256.Sum256(leaf), expires)
	return Chain(signing, link)
}

var Hello = []byte{0, 0, 7, 0, 4, 0, 4, 0, 5}

func Variable(cmd byte, data []byte) []byte {
	return append(binary.BigEndian.AppendUint16([]byte{0, 0, 0, 0, cmd}, uint16(len(data))), data...)
}

func Greeting(Proof []byte) []byte {
	info := make([]byte, 514)
	info[4] = netinfo
	info[9] = 4
	info[10] = 4
	return bytes.Join([][]byte{Hello, Variable(padding, nil), Variable(versions, []byte{0, 3}), Variable(certs, Proof), Variable(challenge, make([]byte, 34)), info}, nil)
}

func MakeLeaf(t *testing.T) tls.Certificate {
	secret := MakeKey(t)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, secret.Public(), secret)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: secret}
}

func Server(conn net.Conn, leaf tls.Certificate, data []byte, next func(*tls.Conn) error) error {
	Server := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true})
	var intro [7]byte
	_, err := io.ReadFull(Server, intro[:])
	if err != nil || intro != [7]byte{0, 0, 7, 0, 2, 0, 4} {
		return ErrLink
	}
	_, err = Server.Write(data)
	if err != nil {
		return err
	}
	var reply [514]byte
	_, err = io.ReadFull(Server, reply[:])
	expected := [514]byte{4: 8, 9: 4, 10: 4, 11: 192, 12: 0, 13: 2, 14: 8}
	if err != nil || reply != expected {
		return ErrLink
	}
	if next != nil {
		return next(Server)
	}
	return nil
}
