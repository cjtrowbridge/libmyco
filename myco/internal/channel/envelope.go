// Protect a public onion descriptor with Tor's two encryption layers.
// This bounded profile has no restricted-discovery identities or cookies.
package channel

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"strings"
)

const outerLabel = "hsdir-superencrypted-data"
const innerLabel = "hsdir-encrypted-data"
const paddedSize = 10000

func (p Period) descriptorKeys(revision uint64, salt []byte, label string) []byte {
	input := append(p.Blinded[:], p.Subcredential[:]...)
	input = binary.BigEndian.AppendUint64(input, revision)
	input = append(input, salt...)
	input = append(input, label...)
	defer clear(input)
	return sha3.SumSHAKE256(input, 80)
}

func transform(keys, data []byte) {
	block, _ := aes.NewCipher(keys[:32])
	cipher.NewCTR(block, keys[32:48]).XORKeyStream(data, data)
}

func layerTag(keys, salt, ciphertext []byte) [32]byte {
	input := append(encapsulate(keys[48:]), encapsulate(salt)...)
	input = append(input, ciphertext...)
	defer clear(input)
	return sha3.Sum256(input)
}

func (p Period) sealLayer(revision uint64, label string, plain []byte) []byte {
	var random [32]byte
	rand.Read(random[:])
	salt := sha3.Sum256(random[:])
	raw := append(salt[:16:16], plain...)
	keys := p.descriptorKeys(revision, raw[:16], label)
	defer clear(keys)
	transform(keys, raw[16:])
	tag := layerTag(keys, raw[:16], raw[16:])
	return append(raw, tag[:]...)
}

func (p Period) readLayer(revision uint64, label string, raw []byte) ([]byte, error) {
	if len(raw) <= 48 || len(raw) > descriptorLimit {
		return nil, ErrLink
	}
	keys := p.descriptorKeys(revision, raw[:16], label)
	defer clear(keys)
	end := len(raw) - 32
	tag := layerTag(keys, raw[:16], raw[16:end])
	if subtle.ConstantTimeCompare(tag[:], raw[end:]) != 1 {
		return nil, ErrLink
	}
	data := bytes.Clone(raw[16:end])
	transform(keys, data)
	return data, nil
}

func armored(kind string, data []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data})
}

// Decode a single canonical object, without accepting skipped input.
func object(kind string, data []byte) ([]byte, []byte) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != kind || !bytes.Equal(armored(kind, block.Bytes), data[:len(data)-len(rest)]) {
		return nil, nil
	}
	return block.Bytes, rest
}

func randomText(size int) string {
	data := make([]byte, size)
	rand.Read(data)
	return base64.RawStdEncoding.EncodeToString(data)
}

func (p Period) wrap(revision uint64, plain []byte) ([]byte, error) {
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, ErrLink
	}
	data := []byte("desc-auth-type x25519\ndesc-auth-ephemeral-key " + base64.StdEncoding.EncodeToString(ephemeral.PublicKey().Bytes()) + "\n")
	for range 16 {
		data = append(data, "auth-client "+randomText(8)+" "+randomText(16)+" "+randomText(16)+"\n"...)
	}
	data = append(data, "encrypted\n"...)
	data = append(data, armored("MESSAGE", p.sealLayer(revision, innerLabel, plain))...)
	if len(data) > paddedSize {
		return nil, ErrLink
	}
	data = append(data, make([]byte, paddedSize-len(data))...)
	return p.sealLayer(revision, outerLabel, data), nil
}

func (p Period) unwrap(revision uint64, raw []byte) ([]byte, error) {
	data, err := p.readLayer(revision, outerLabel, raw)
	if err != nil || len(data) < paddedSize {
		return nil, ErrLink
	}
	prefix, blob, ok := bytes.Cut(bytes.TrimRight(data, "\x00"), []byte("\nencrypted\n"))
	if !ok {
		return nil, ErrLink
	}
	lines := strings.Split(string(prefix), "\n")
	if len(lines) != 18 || lines[0] != "desc-auth-type x25519" || !strings.HasPrefix(lines[1], "desc-auth-ephemeral-key ") {
		return nil, ErrLink
	}
	ephem, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(lines[1], "desc-auth-ephemeral-key "))
	if err != nil || len(ephem) != 32 {
		return nil, ErrLink
	}
	for _, line := range lines[2:] {
		fields := strings.Split(line, " ")
		if len(fields) != 4 || fields[0] != "auth-client" {
			return nil, ErrLink
		}
		for i, size := range []int{8, 16, 16} {
			value, err := base64.RawStdEncoding.Strict().DecodeString(fields[i+1])
			if err != nil || len(value) != size {
				return nil, ErrLink
			}
		}
	}
	// Some services omit the newline after the final PEM boundary.
	if bytes.HasSuffix(blob, []byte("-----END MESSAGE-----")) {
		blob = append(blob, 10)
	}
	inner, tail := object("MESSAGE", blob)
	if len(tail) != 0 {
		return nil, ErrLink
	}
	return p.readLayer(revision, innerLabel, inner)
}
