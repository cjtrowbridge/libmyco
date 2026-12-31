// Implement the Tor ntor-v3 client transcript with standard Go primitives.
// This profile requests no extensions and never releases unauthenticated keys.
package channel

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
)

const protocol = "ntor3-curve25519-sha3_256-1"

type pending struct {
	secret  *ecdh.PrivateKey
	shared  []byte
	request [129]byte
}

type material [92]byte

func encapsulate(value []byte) []byte {
	return append(binary.BigEndian.AppendUint64(nil, uint64(len(value))), value...)
}

func ntorInput(tag string, fields ...[]byte) []byte {
	data := encapsulate([]byte(protocol + ":" + tag))
	for _, field := range fields {
		data = append(data, field...)
	}
	return data
}

func cryptMessage(key, data []byte) {
	block, _ := aes.NewCipher(key[:32])
	stream := cipher.NewCTR(block, make([]byte, aes.BlockSize))
	stream.XORKeyStream(data, data)
}

func exchange(secret *ecdh.PrivateKey, encoded []byte) ([]byte, error) {
	public, err := ecdh.X25519().NewPublicKey(encoded)
	if err != nil {
		return nil, ErrLink
	}
	return secret.ECDH(public)
}

func begin(id, onion [32]byte, secret *ecdh.PrivateKey) (*pending, error) {
	shared, err := exchange(secret, onion[:])
	if err != nil || id == [32]byte{} {
		return nil, ErrLink
	}
	x := secret.PublicKey().Bytes()
	input := ntorInput("kdf_phase1", shared, id[:], x, onion[:], []byte(protocol), encapsulate([]byte("circuit extend")))
	keys := sha3.SumSHAKE256(input, 64)
	clear(input)
	defer clear(keys)
	state := &pending{secret: secret, shared: shared}
	req := state.request[:]
	copy(req, id[:])
	copy(req[32:], onion[:])
	copy(req[64:], x)
	cryptMessage(keys[:32], req[96:97])
	data := ntorInput("msg_mac", encapsulate(keys[32:]), req[:97])
	mac := sha3.Sum256(data)
	clear(data)
	copy(req[97:], mac[:])
	return state, nil
}

func (p *pending) discard() {
	clear(p.shared)
	p.secret = nil
}

func (p *pending) finish(reply []byte) (material, error) {
	defer p.discard()
	if p.secret == nil || len(reply) != 65 {
		return material{}, ErrLink
	}
	y := reply[:32]
	ephemeral, err := exchange(p.secret, y)
	if err != nil {
		return material{}, ErrLink
	}
	defer clear(ephemeral)
	req := p.request[:]
	data := ntorInput("verify", ephemeral, p.shared, req[:96], y, []byte(protocol), encapsulate([]byte("circuit extend")))
	verify := sha3.Sum256(data)
	clear(data)
	auth := sha3.Sum256(ntorInput("auth_final", verify[:], req[:64], y, req[64:96], req[97:], encapsulate(reply[64:]), []byte(protocol), []byte("Server")))
	if subtle.ConstantTimeCompare(auth[:], reply[32:64]) != 1 {
		return material{}, ErrLink
	}
	data = ntorInput("key_seed", ephemeral, p.shared, req[:96], y, []byte(protocol), encapsulate([]byte("circuit extend")))
	seed := sha3.Sum256(data)
	clear(data)
	data = ntorInput("kdf_final", seed[:])
	clear(seed[:])
	output := sha3.SumSHAKE256(data, 32+92)
	clear(data)
	defer clear(output)
	message := [1]byte{reply[64]}
	cryptMessage(output[:32], message[:])
	if message[0] != 0 {
		return material{}, ErrLink
	}
	return material(output[32:]), nil
}
