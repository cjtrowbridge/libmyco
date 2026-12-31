// Authenticate a v3 authority signing key against an independently pinned
// identity. Certificates and address annotations never add trust anchors.
package directory

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"time"
)

const maxCertificate = 16 << 10

// readObject consumes exactly the first PEM object, without allowing the
// decoder to skip a malformed block and use a later one.
func readObject(data []byte, kind string) ([]byte, []byte) {
	if !bytes.HasPrefix(data, []byte("-----BEGIN "+kind+"-----\n")) {
		return nil, nil
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != kind || len(block.Headers) != 0 || bytes.Count(data[:len(data)-len(rest)], []byte("-----BEGIN ")) != 1 {
		return nil, nil
	}
	return block.Bytes, rest
}

func certified(pin string, doc []byte) (Authority, error) {
	const first = "dir-key-certificate-version 3\n"
	if len(doc) > maxCertificate || !bytes.HasPrefix(doc, []byte(first)) || bytes.ContainsAny(doc, "\r\t\x00") {
		return Authority{}, ErrRoster
	}
	var a Authority
	var identity *rsa.PublicKey
	var cross []byte
	seen := make(map[string]bool)
	for rest := doc[len(first):]; len(rest) > 0; {
		var line []byte
		line, rest, _ = bytes.Cut(rest, []byte("\n"))
		field, value, space := strings.Cut(string(line), " ")
		if seen[field] || space != (field == "fingerprint" || field == "dir-key-published" || field == "dir-key-expires" || field == "dir-address") {
			return Authority{}, ErrRoster
		}
		seen[field] = true
		switch field {
		case "dir-address":
			// Directory transport addresses must never come from this field.
		case "fingerprint":
			if !fingerprint(pin) || value != pin {
				return Authority{}, ErrRoster
			}
			a.Identity = pin
		case "dir-key-published", "dir-key-expires":
			ts, err := time.Parse(layout, value)
			if err != nil || ts.Format(layout) != value {
				return Authority{}, ErrRoster
			}
			if field == "dir-key-published" {
				a.Published = ts
			} else {
				a.Expires = ts
			}
		case "dir-identity-key", "dir-signing-key":
			var der []byte
			der, rest = readObject(rest, "RSA PUBLIC KEY")
			key, err := x509.ParsePKCS1PublicKey(der)
			if err != nil || !validKey(key) || !bytes.Equal(der, x509.MarshalPKCS1PublicKey(key)) {
				return Authority{}, ErrRoster
			}
			if field == "dir-identity-key" {
				identity = key
			} else {
				a.SigningKey = key
			}
		case "dir-key-crosscert":
			kind := "ID SIGNATURE"
			if bytes.HasPrefix(rest, []byte("-----BEGIN SIGNATURE-----")) {
				kind = "SIGNATURE"
			}
			cross, rest = readObject(rest, kind)
		case "dir-key-certification":
			if identity == nil || a.SigningKey == nil || a.Identity == "" || a.Published.IsZero() || !a.Published.Before(a.Expires) || identity.Equal(a.SigningKey) {
				return Authority{}, ErrRoster
			}
			id := sha1.Sum(x509.MarshalPKCS1PublicKey(identity))
			if strings.ToUpper(hex.EncodeToString(id[:])) != pin || rsa.VerifyPKCS1v15(a.SigningKey, 0, id[:], cross) != nil {
				return Authority{}, ErrRoster
			}
			// The certification includes the newline after its keyword.
			digest := sha1.Sum(doc[:len(doc)-len(rest)])
			sig, tail := readObject(rest, "SIGNATURE")
			if len(tail) != 0 || rsa.VerifyPKCS1v15(identity, 0, digest[:], sig) != nil {
				return Authority{}, ErrRoster
			}
			return a, nil
		default:
			return Authority{}, ErrRoster
		}
	}
	return Authority{}, ErrRoster
}
