// Authenticate a pinned Ed25519 libp2p identity over an existing stream.
// No public dialer, DNS resolver or general certificate signing interface.
package ipfs

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net"
	"time"
)

var peerOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 53594, 1, 1}
var ErrPeer = errors.New("myco: IPFS peer authentication failed")

const peerDomain = "libp2p-tls-handshake:"

type signedKey struct {
	Key, Signature []byte
}

func peerCert(host ed25519.PrivateKey, now time.Time) (tls.Certificate, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	spki, _ := x509.MarshalPKIXPublicKey(pub)
	sig := ed25519.Sign(host, append([]byte(peerDomain), spki...))
	encoded := append([]byte{8, 1, 18, 32}, host[32:]...)
	ext, _ := asn1.Marshal(signedKey{encoded, sig})
	cert := x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(10 * time.Minute),
		ExtraExtensions: []pkix.Extension{{Id: peerOID, Critical: true, Value: ext}},
	}
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, pub, key)
	if err != nil {
		clear(key)
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func verifyPeer(state tls.ConnectionState, expected [32]byte, now time.Time) error {
	if len(state.PeerCertificates) != 1 || state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "libp2p" || state.DidResume {
		return ErrPeer
	}
	cert := state.PeerCertificates[0]
	if len(cert.Raw) > 4096 || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) || cert.SignatureAlgorithm != x509.PureEd25519 ||
		!bytes.Equal(cert.RawIssuer, cert.RawSubject) || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return ErrPeer
	}
	for _, oid := range cert.UnhandledCriticalExtensions {
		if !oid.Equal(peerOID) {
			return ErrPeer
		}
	}
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(peerOID) {
			continue
		}
		var proof signedKey
		tail, err := asn1.Unmarshal(ext.Value, &proof)
		if err != nil || len(tail) != 0 || !bytes.Equal(proof.Key, append([]byte{8, 1, 18, 32}, expected[:]...)) {
			return ErrPeer
		}
		canonical, _ := asn1.Marshal(proof)
		if !bytes.Equal(canonical, ext.Value) || !ed25519.Verify(expected[:], append([]byte(peerDomain), cert.RawSubjectPublicKeyInfo...), proof.Signature) {
			return ErrPeer
		}
		return nil
	}
	return ErrPeer
}

// Authenticate accepts only a supplied stream and independent peer pin.
// The caller owns host and must clear it after use.
func Authenticate(ctx context.Context, conn net.Conn, host ed25519.PrivateKey, key [32]byte, server bool) (*tls.Conn, error) {
	if len(host) != 64 || [32]byte(host[32:]) == key || key == [32]byte{} {
		conn.Close()
		return nil, ErrPeer
	}
	cert, err := peerCert(host, time.Now())
	if err != nil {
		conn.Close()
		return nil, ErrPeer
	}
	defer clear(cert.PrivateKey.(ed25519.PrivateKey))
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		NextProtos: []string{"libp2p"}, Certificates: []tls.Certificate{cert},
		SessionTicketsDisabled: true,
		// libp2p authenticates the expected host key instead of a Web PKI name.
		InsecureSkipVerify: !server,
		VerifyConnection: func(s tls.ConnectionState) error {
			err := verifyPeer(s, key, time.Now())
			if err != nil {
				conn.Close()
			}
			return err
		},
	}
	var session *tls.Conn
	if server {
		cfg.ClientAuth = tls.RequireAnyClientCert
		session = tls.Server(conn, cfg)
	} else {
		session = tls.Client(conn, cfg)
	}
	err = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err == nil {
		err = session.HandshakeContext(ctx)
	}
	if err != nil || ctx.Err() != nil || conn.SetDeadline(time.Time{}) != nil {
		conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrPeer
	}
	return session, nil
}
