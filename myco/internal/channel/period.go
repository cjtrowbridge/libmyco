// Apply Tor's v3 key-blinding scheme to a descriptor signing certificate.
// No general-purpose signing API or blinded secret leaves this file.
package channel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"
	"math"
	"time"

	ed "filippo.io/edwards25519"
)

// Use the default 24-hour profile. The period number must come from an
// authenticated consensus, independently of any descriptor being checked.
const periodMinutes = 1440
const basepoint = "(15112221349535400772501151409588531511454012693041857206046113283949847762202, 46316835694926478169428394003475163141307993866256225615783033603165251855960)"

type Period struct {
	Blinded, Subcredential [32]byte
}

func factor(public [32]byte, number uint64) *ed.Scalar {
	input := append([]byte("Derive temporary signing key\x00"), public[:]...)
	input = append(input, basepoint+"key-blind"...)
	input = binary.BigEndian.AppendUint64(input, number)
	input = binary.BigEndian.AppendUint64(input, periodMinutes)
	h := sha3.Sum256(input)
	scalar, _ := new(ed.Scalar).SetBytesWithClamping(h[:])
	return scalar
}

func canonical(public [32]byte) (*ed.Point, error) {
	p, err := new(ed.Point).SetBytes(public[:])
	if err != nil || !bytes.Equal(public[:], p.Bytes()) || new(ed.Point).MultByCofactor(p).Equal(ed.NewIdentityPoint()) == 1 {
		return nil, ErrLink
	}
	return p, nil
}

func Derive(public [32]byte, number uint64) (Period, error) {
	p, err := canonical(public)
	if err != nil {
		return Period{}, err
	}
	blinded := new(ed.Point).ScalarMult(factor(public, number), p).Bytes()
	cred := sha3.Sum256(append([]byte("credential"), public[:]...))
	sub := sha3.Sum256(append(append([]byte("subcredential"), cred[:]...), blinded...))
	return Period{[32]byte(blinded), sub}, nil
}

// Ed25519 signs a short, fixed-format type 8 certificate using the Tor
// expanded period key. The certificate always includes the blinded signer.
func certify(identity ed25519.PrivateKey, number uint64, signing [32]byte, expires time.Time) ([]byte, error) {
	hours := expires.Unix() / 3600
	if len(identity) != ed25519.PrivateKeySize || hours <= 0 || hours > math.MaxUint32 {
		return nil, ErrLink
	}
	pub := [32]byte(identity[32:])
	expected := ed25519.NewKeyFromSeed(identity[:32])
	defer clear(expected)
	if !expected.Equal(identity) || signing == pub {
		return nil, ErrLink
	}
	_, err := canonical(signing)
	if err != nil {
		return nil, ErrLink
	}
	period, err := Derive(pub, number)
	if err != nil || signing == period.Blinded {
		return nil, ErrLink
	}
	msg := binary.BigEndian.AppendUint32([]byte{1, 8}, uint32(hours))
	msg = append(msg, 1)
	msg = append(msg, signing[:]...)
	msg = append(msg, 1, 0, 32, 4, 0)
	msg = append(msg, period.Blinded[:]...)
	expanded := sha512.Sum512(identity[:32])
	defer clear(expanded[:])
	scalar, _ := new(ed.Scalar).SetBytesWithClamping(expanded[:32])
	defer scalar.Set(ed.NewScalar())
	scalar.Multiply(scalar, factor(pub, number))
	prefix := sha512.New()
	prefix.Write([]byte("Derive temporary signing key hash input"))
	prefix.Write(expanded[32:])
	secret := prefix.Sum(nil)
	defer clear(secret)
	nonce := hashScalar(secret[:32], msg)
	defer nonce.Set(ed.NewScalar())
	r := new(ed.Point).ScalarBaseMult(nonce).Bytes()
	challenge := hashScalar(r, period.Blinded[:], msg)
	response := new(ed.Scalar).MultiplyAdd(challenge, scalar, nonce)
	sig := append(r, response.Bytes()...)
	if !ed25519.Verify(period.Blinded[:], msg, sig) {
		return nil, ErrLink
	}
	return append(msg, sig...), nil
}

func hashScalar(fields ...[]byte) *ed.Scalar {
	digest := sha512.New()
	for _, field := range fields {
		digest.Write(field)
	}
	data := digest.Sum(nil)
	defer clear(data)
	scalar, _ := new(ed.Scalar).SetUniformBytes(data)
	return scalar
}
