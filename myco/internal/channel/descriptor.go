// Encode and authenticate a one-introduction public v3 onion descriptor.
// Require the caller's trusted identity, period and directory-selected relay.
package channel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"strconv"
	"time"

	ed "filippo.io/edwards25519"
	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

const descriptorLimit = 50000
const descriptorHeader = "hs-descriptor 3\ndescriptor-lifetime 180\ndescriptor-signing-key-cert\n"
const descriptorDomain = "Tor onion service descriptor sig v3"
const certificateType = "ED25519 CERT"

func certBody(kind byte, expires time.Time, subject, issuer [32]byte) []byte {
	data := binary.BigEndian.AppendUint32([]byte{1, kind}, uint32(expires.Unix()/3600))
	data = append(data, 1)
	data = append(data, subject[:]...)
	data = append(data, 1, 0, 32, 4, 0)
	return append(data, issuer[:]...)
}

func issue(key ed25519.PrivateKey, kind byte, expires time.Time, value [32]byte) []byte {
	data := certBody(kind, expires, value, [32]byte(key[32:]))
	return armored(certificateType, append(data, ed25519.Sign(key, data)...))
}

func introductionPrefix(hop directory.Hop) []byte {
	encode := base64.StdEncoding.EncodeToString
	return []byte("create2-formats 2\nintroduction-point " + encode(specifiers(hop)) + "\nonion-key ntor " + encode(hop.Ntor[:]) + "\nauth-key\n")
}

func (s *Service) inner(key ed25519.PrivateKey, expires time.Time, hop directory.Hop) []byte {
	data := append(introductionPrefix(hop), issue(key, 9, expires, s.offer.Auth)...)
	data = append(data, "enc-key ntor "+base64.StdEncoding.EncodeToString(s.offer.Encryption[:])+"\nenc-key-cert\n"...)
	raw := s.key.Bytes()
	defer clear(raw)
	scalar, _ := new(ed.Scalar).SetBytesWithClamping(raw)
	defer scalar.Set(ed.NewScalar())
	equivalent := [32]byte(new(ed.Point).ScalarBaseMult(scalar).Bytes())
	equivalent[31] &= 127
	return append(data, issue(key, 11, expires, equivalent)...)
}

// Descriptor creates a fresh local envelope. The caller owns persistent
// period and revision selection and must not republish an older revision.
func (s *Service) Descriptor(identity ed25519.PrivateKey, number, revision uint64, hop directory.Hop, now time.Time) ([]byte, error) {
	if !hop.Introduction || !hop.Endpoint.Addr().Is4() || len(identity) != 64 || now.IsZero() {
		return nil, ErrLink
	}
	p, err := Derive([32]byte(identity[32:]), number)
	if err != nil || p.Subcredential != s.offer.Subcredential {
		return nil, ErrLink
	}
	signing, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, ErrLink
	}
	defer clear(key)
	expires := now.Add(4 * time.Hour)
	cert, err := certify(identity, number, [32]byte(signing), expires)
	if err != nil {
		return nil, err
	}
	encrypted, err := p.wrap(revision, s.inner(key, expires, hop))
	if err != nil {
		return nil, err
	}
	data := append([]byte(descriptorHeader), armored(certificateType, cert)...)
	data = append(data, "revision-counter "+strconv.FormatUint(revision, 10)+"\nsuperencrypted\n"...)
	data = append(data, armored("MESSAGE", encrypted)...)
	sig := ed25519.Sign(key, append([]byte(descriptorDomain), data...))
	return append(data, "signature "+base64.RawStdEncoding.EncodeToString(sig)+"\n"...), nil
}

// ReadDescriptor requires a strictly newer revision than the supplied cursor.
// A nil cursor accepts a first revision including zero.
func (p Period) ReadDescriptor(raw []byte, previous *uint64, hop directory.Hop, now time.Time) (Offer, uint64, error) {
	if !hop.Introduction || !hop.Endpoint.Addr().Is4() {
		return Offer{}, 0, ErrLink
	}
	data, signer, revision, err := p.openDescriptor(raw, previous, now)
	if err != nil {
		return Offer{}, 0, err
	}
	offer, err := p.readInner(data, signer, hop, now)
	if err != nil {
		return Offer{}, 0, err
	}
	return offer, revision, nil
}

func (p Period) openDescriptor(raw []byte, previous *uint64, now time.Time) ([]byte, [32]byte, uint64, error) {
	if len(raw) > descriptorLimit || now.IsZero() || !bytes.HasPrefix(raw, []byte(descriptorHeader)) {
		return nil, [32]byte{}, 0, ErrLink
	}
	_, err := canonical(p.Blinded)
	if err != nil {
		return nil, [32]byte{}, 0, ErrLink
	}
	cert, rest := object(certificateType, raw[len(descriptorHeader):])
	signer, ok := subject(cert, 8, p.Blinded, now)
	if !ok || signer == p.Blinded {
		return nil, [32]byte{}, 0, ErrLink
	}
	_, err = canonical(signer)
	counter, blob, found := bytes.Cut(rest, []byte("\nsuperencrypted\n"))
	number, ok := bytes.CutPrefix(counter, []byte("revision-counter "))
	revision, parseErr := strconv.ParseUint(string(number), 10, 64)
	if err != nil || !found || !ok || parseErr != nil || strconv.FormatUint(revision, 10) != string(number) || previous != nil && revision <= *previous {
		return nil, [32]byte{}, 0, ErrLink
	}
	encrypted, tail := object("MESSAGE", blob)
	if len(tail) != len("signature ")+86+1 || !bytes.HasPrefix(tail, []byte("signature ")) || tail[len(tail)-1] != '\n' {
		return nil, [32]byte{}, 0, ErrLink
	}
	sig, err := base64.RawStdEncoding.Strict().DecodeString(string(tail[10 : len(tail)-1]))
	if err != nil || !ed25519.Verify(signer[:], append([]byte(descriptorDomain), raw[:len(raw)-len(tail)]...), sig) {
		return nil, [32]byte{}, 0, ErrLink
	}
	data, err := p.unwrap(revision, encrypted)
	if err != nil {
		return nil, [32]byte{}, 0, ErrLink
	}
	return data, signer, revision, nil
}

func (p Period) readInner(data []byte, signer [32]byte, hop directory.Hop, now time.Time) (Offer, error) {
	data, ok := bytes.CutPrefix(data, introductionPrefix(hop))
	if !ok {
		return Offer{}, ErrLink
	}
	cert, data := object(certificateType, data)
	auth, ok := subject(cert, 9, signer, now)
	if !ok || auth == signer {
		return Offer{}, ErrLink
	}
	_, err := canonical(auth)
	data, ok = bytes.CutPrefix(data, []byte("enc-key ntor "))
	if err != nil || !ok {
		return Offer{}, ErrLink
	}
	encoded, rest, _ := bytes.Cut(data, []byte("\nenc-key-cert\n"))
	enc, err := base64.StdEncoding.Strict().DecodeString(string(encoded))
	cert, tail := object(certificateType, rest)
	eq, ok := subject(cert, 11, signer, now)
	if err != nil || len(enc) != 32 || !ok || len(tail) != 0 || eq[31]&128 != 0 {
		return Offer{}, ErrLink
	}
	point, err := canonical(eq)
	if err != nil || !bytes.Equal(point.BytesMontgomery(), enc) {
		return Offer{}, ErrLink
	}
	return Offer{auth, [32]byte(enc), p.Subcredential}, nil
}
