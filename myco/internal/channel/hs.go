// Handle the Tor hs-ntor transcript using standard X25519, AES and SHA-3.
// Never translate an introduced link specifier into an outbound destination.
package channel

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"sync"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

const (
	hsProtocol       = "tor-hs-ntor-curve25519-sha3-256-1"
	hsExtract        = hsProtocol + ":hs_key_extract"
	hsExpand         = hsProtocol + ":hs_key_expand"
	introductionSize = 490
	maxIntroductions = 1024
)

// Offer must come from an authenticated service descriptor. Subcredential
// binds the descriptor period and onion identity to the handshake.
type Offer struct {
	Auth, Encryption, Subcredential [32]byte
}

// Service is scoped to a single introduction key and descriptor period.
type Service struct {
	mu    sync.Mutex
	offer Offer
	key   *ecdh.PrivateKey
	seen  map[[32]byte]bool
}

func NewService(auth, subcredential [32]byte) (*Service, error) {
	if auth == [32]byte{} || subcredential == [32]byte{} {
		return nil, ErrLink
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, ErrLink
	}
	offer := Offer{auth, [32]byte(key.PublicKey().Bytes()), subcredential}
	return &Service{offer: offer, key: key, seen: make(map[[32]byte]bool)}, nil
}

func (s *Service) Offer() Offer {
	return s.offer
}

func hsMAC(key, data []byte) [32]byte {
	raw := append(encapsulate(key), data...)
	tag := sha3.Sum256(raw)
	clear(raw)
	return tag
}

func (o Offer) introKeys(shared, x []byte) []byte {
	input := bytes.Join([][]byte{shared, o.Auth[:], x, o.Encryption[:], []byte(hsProtocol), []byte(hsExtract), []byte(hsExpand), o.Subcredential[:]}, nil)
	defer clear(input)
	return sha3.SumSHAKE256(input, 64)
}

func (o Offer) header() []byte {
	raw := make([]byte, 56)
	raw[20] = 2
	raw[22] = 32
	copy(raw[23:], o.Auth[:])
	return raw
}

func (o Offer) encrypt(shared, x, plain []byte) []byte {
	keys := o.introKeys(shared, x)
	defer clear(keys)
	msg := append(o.header(), x...)
	msg = append(msg, plain...)
	cryptMessage(keys[:32], msg[88:])
	tag := hsMAC(keys[32:], msg)
	return append(msg, tag[:]...)
}

func (o Offer) confirm(xy, xb, x, y []byte) (seed, auth [32]byte) {
	input := bytes.Join([][]byte{xy, xb, o.Auth[:], o.Encryption[:], x, y, []byte(hsProtocol)}, nil)
	defer clear(input)
	seed = hsMAC(input, []byte(hsExtract))
	verify := hsMAC(input, []byte(hsProtocol+":hs_verify"))
	proof := bytes.Join([][]byte{verify[:], o.Auth[:], o.Encryption[:], y, x, []byte(hsProtocol + "Server")}, nil)
	auth = hsMAC(proof, []byte(hsProtocol+":hs_mac"))
	return seed, auth
}

type sessionKeys [128]byte

func expand(seed [32]byte) sessionKeys {
	return sessionKeys(sha3.SumSHAKE256(append(seed[:], hsExpand...), 128))
}

type Meeting struct {
	circuit *Circuit
	mu      sync.Mutex
	secret  *ecdh.PrivateKey
	shared  []byte
	offer   Offer
}

// Introduce prepares a single client request for a previously verified
// rendezvous point. This step never sends data or interprets a network hint.
func Introduce(o Offer, rp directory.Hop, cookie [20]byte) (*Meeting, []byte, error) {
	if !rp.Rendezvous || !rp.Endpoint.Addr().Is4() || o.Auth == [32]byte{} || o.Subcredential == [32]byte{} || cookie == [20]byte{} {
		return nil, nil, ErrLink
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, ErrLink
	}
	shared, err := exchange(x, o.Encryption[:])
	if err != nil {
		return nil, nil, ErrLink
	}
	plain := make([]byte, introductionSize-120)
	defer clear(plain)
	copy(plain, cookie[:])
	plain[21] = 1
	plain[23] = 32
	copy(plain[24:], rp.Ntor[:])
	copy(plain[56:], specifiers(rp))
	raw := o.encrypt(shared, x.PublicKey().Bytes(), plain)
	return &Meeting{secret: x, shared: shared, offer: o}, raw, nil
}

// Accept verifies an introduction against a separately chosen directory hop.
// A service never follows a client-supplied endpoint. Fail closed at capacity.
// The 84-byte response goes only on a separately authenticated service circuit.
func (s *Service) Accept(raw []byte, rp directory.Hop) ([84]byte, sessionKeys, error) {
	return s.accept(raw, func([20]byte) directory.Hop {
		return rp
	})
}

// Resolve only the authenticated relay fingerprint. The returned signed
// hop must match every advertised field before any circuit extension.
func (s *Service) accept(raw []byte, resolve func([20]byte) directory.Hop) ([84]byte, sessionKeys, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var empty [84]byte
	if len(raw) < 246 || len(raw) > introductionSize ||
		!bytes.Equal(raw[:56], s.offer.header()) || len(s.seen) >= maxIntroductions {
		return empty, sessionKeys{}, ErrLink
	}
	x := [32]byte(raw[56:88])
	if s.seen[x] {
		return empty, sessionKeys{}, ErrLink
	}
	shared, err := exchange(s.key, x[:])
	if err != nil {
		return empty, sessionKeys{}, ErrLink
	}
	defer clear(shared)
	keys := s.offer.introKeys(shared, x[:])
	defer clear(keys)
	end := len(raw) - 32
	mac := hsMAC(keys[32:], raw[:end])
	if subtle.ConstantTimeCompare(mac[:], raw[end:]) != 1 {
		return empty, sessionKeys{}, ErrLink
	}
	plain := bytes.Clone(raw[88:end])
	defer clear(plain)
	cryptMessage(keys[:32], plain)
	rp := resolve([20]byte(plain[67:87]))
	if !rp.Rendezvous || !rp.Endpoint.Addr().Is4() || [20]byte(plain[:20]) == [20]byte{} || [4]byte(plain[20:24]) != [4]byte{0, 1, 0, 32} ||
		[32]byte(plain[24:56]) != rp.Ntor || !bytes.Equal(plain[56:121], specifiers(rp)) || len(bytes.Trim(plain[121:], "\x00")) != 0 {
		return empty, sessionKeys{}, ErrLink
	}
	y, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return empty, sessionKeys{}, ErrLink
	}
	xy, err := exchange(y, x[:])
	if err != nil {
		return empty, sessionKeys{}, ErrLink
	}
	defer clear(xy)
	pub := y.PublicKey().Bytes()
	seed, proof := s.offer.confirm(xy, shared, x[:], pub)
	var response [84]byte
	copy(response[:20], plain[:20])
	copy(response[20:52], pub)
	copy(response[52:], proof[:])
	s.seen[x] = true
	return response, expand(seed), nil
}

// Finish accepts exactly the proof forwarded in RENDEZVOUS2. Any attempt
// consumes the client ephemeral, including a failed check.
func (m *Meeting) Finish(reply []byte) (sessionKeys, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := m.secret
	m.secret = nil
	defer clear(m.shared)
	if key == nil || len(reply) != 64 {
		return sessionKeys{}, ErrLink
	}
	xy, err := exchange(key, reply[:32])
	if err != nil {
		return sessionKeys{}, ErrLink
	}
	defer clear(xy)
	seed, proof := m.offer.confirm(xy, m.shared, key.PublicKey().Bytes(), reply[:32])
	if subtle.ConstantTimeCompare(proof[:], reply[32:]) != 1 {
		return sessionKeys{}, ErrLink
	}
	return expand(seed), nil
}
