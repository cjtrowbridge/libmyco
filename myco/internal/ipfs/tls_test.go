// Exercise the libp2p proof independently of the installation record.
// Reject unknown critical extensions and mismatched peer evidence.
package ipfs

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
	"time"
)

func TestSEC001PeerProof(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	pair, err := peerCert(key, now)
	if err != nil {
		t.Fatal(err)
	}
	raw := pair.Certificate[0]
	check := func(change func(*tls.ConnectionState), want error) {
		t.Helper()
		cert, err := x509.ParseCertificate(bytes.Clone(raw))
		if err != nil {
			t.Fatal(err)
		}
		state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, Version: tls.VersionTLS13, NegotiatedProtocol: "libp2p"}
		if change != nil {
			change(&state)
		}
		if verifyPeer(state, [32]byte(pub), now) != want {
			t.Fatal("unexpected peer proof")
		}
	}
	check(nil, nil)
	check(func(s *tls.ConnectionState) {
		cert := s.PeerCertificates[0]
		cert.Extensions = append([]pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3}}}, cert.Extensions...)
	}, nil)
	for _, change := range []func(*tls.ConnectionState){
		func(s *tls.ConnectionState) {
			s.NegotiatedProtocol = "http"
		},
		func(s *tls.ConnectionState) {
			s.PeerCertificates = nil
		},
		func(s *tls.ConnectionState) {
			s.PeerCertificates[0].NotAfter = now
		},
		func(s *tls.ConnectionState) {
			s.PeerCertificates[0].Signature[0] ^= 1
		},
		func(s *tls.ConnectionState) {
			s.PeerCertificates[0].UnhandledCriticalExtensions = []asn1.ObjectIdentifier{{1, 2, 3}}
		},
		func(s *tls.ConnectionState) {
			s.PeerCertificates[0].Extensions = nil
		},
		func(s *tls.ConnectionState) {
			s.PeerCertificates[0].Extensions[0].Value = nil
		},
		func(s *tls.ConnectionState) {
			c := s.PeerCertificates[0]
			c.RawSubjectPublicKeyInfo = bytes.Clone(c.RawSubjectPublicKeyInfo)
			c.RawSubjectPublicKeyInfo[1] ^= 1
		},
	} {
		check(change, ErrPeer)
	}
}
