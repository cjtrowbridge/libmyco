// Verify a modern Tor responder's CERTS cell against its expected Ed25519
// relay identity and the exact certificate used on the current TLS stream.
package channel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"time"
)

func authentic(body []byte, identity [32]byte, leaf []byte, now time.Time) bool {
	if len(body) == 0 || identity == [32]byte{} || len(leaf) == 0 || now.IsZero() {
		return false
	}
	var seen [256]bool
	count := int(body[0])
	body = body[1:]
	var signing, tls []byte
	for range count {
		if len(body) < 3 || seen[body[0]] {
			return false
		}
		kind := body[0]
		seen[kind] = true
		size := int(binary.BigEndian.Uint16(body[1:]))
		body = body[3:]
		if size > len(body) {
			return false
		}
		switch kind {
		case 4:
			signing = body[:size]
		case 5:
			tls = body[:size]
		}
		body = body[size:]
	}
	// Ignore unrecognized certificates and trailing cell padding. Do not
	// infer an RSA identity from any unverified legacy certificate.
	key, ok := subject(signing, 4, identity, now)
	if !ok || key == identity || key == [32]byte{} {
		return false
	}
	digest, ok := subject(tls, 5, key, now)
	return ok && digest == sha256.Sum256(leaf)
}

func subject(cert []byte, kind byte, signer [32]byte, now time.Time) ([32]byte, bool) {
	var zero [32]byte
	if len(cert) < 40+ed25519.SignatureSize || cert[0] != 1 || cert[1] != kind {
		return zero, false
	}
	expiry := int64(binary.BigEndian.Uint32(cert[2:])) * 3600
	if now.Unix() >= expiry || cert[6] != 1 && !(kind == 5 && cert[6] == 3) {
		return zero, false
	}
	end := len(cert) - ed25519.SignatureSize
	if !ed25519.Verify(signer[:], cert[:end], cert[end:]) {
		return zero, false
	}
	fields := cert[40:end]
	found := false
	for range int(cert[39]) {
		if len(fields) < 4 {
			return zero, false
		}
		size := int(binary.BigEndian.Uint16(fields))
		tag, flags := fields[2], fields[3]
		fields = fields[4:]
		if size > len(fields) {
			return zero, false
		}
		if tag == 4 {
			if found || !bytes.Equal(fields[:size], signer[:]) {
				return zero, false
			}
			found = true
		} else if flags&1 != 0 {
			return zero, false
		}
		fields = fields[size:]
	}
	if len(fields) != 0 || (kind == 4 || kind == 8 || kind == 9 || kind == 11) && !found {
		return zero, false
	}
	return [32]byte(cert[7:39]), true
}
