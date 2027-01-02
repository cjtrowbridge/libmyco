// Bind a supported introduction to independently authenticated directory data.
// Treat the signed service's link specifiers as hints, never dial targets.
package channel

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

type Introduction struct {
	Index    int
	Revision uint64
	Offer    Offer
	digest   [32]byte
}

func (p Period) resolve(raw []byte, previous *uint64, s directory.Snapshot, docs map[[32]byte][]byte, now time.Time) (Introduction, error) {
	data, signer, seq, err := p.openDescriptor(raw, previous, now)
	if err != nil {
		return Introduction{}, err
	}
	index, offer, err := p.selectIntro(data, signer, s, docs, now)
	if err != nil {
		return Introduction{}, err
	}
	return Introduction{index, seq, offer, sha256.Sum256(raw)}, nil
}

// Only parse candidates after authenticating the entire descriptor.
// Ignore unsupported candidates without trusting any advertised address.
func (p Period) selectIntro(data []byte, signer [32]byte, s directory.Snapshot, docs map[[32]byte][]byte, now time.Time) (int, Offer, error) {
	const prefix = "create2-formats 2\nintroduction-point "
	tail, ok := bytes.CutPrefix(data, []byte(prefix))
	parts := bytes.SplitN(tail, []byte("\nintroduction-point "), 21)
	if !ok || len(parts) > 20 {
		return 0, Offer{}, ErrLink
	}
	start, err := rand.Int(rand.Reader, big.NewInt(int64(len(parts))))
	if err != nil {
		return 0, Offer{}, ErrLink
	}
	for i := range parts {
		part := parts[(int(start.Int64())+i)%len(parts)]
		one := append([]byte(prefix), part...)
		if !bytes.HasSuffix(one, []byte("\n")) {
			one = append(one, 10)
		}
		id, err := introIdentity(one)
		if err != nil {
			continue
		}
		index, hop, err := s.Introduction(now, id, docs)
		if err != nil {
			continue
		}
		offer, err := p.readInner(one, signer, hop, now)
		if err == nil {
			return index, offer, nil
		}
	}
	return 0, Offer{}, ErrLink
}

func introIdentity(data []byte) ([20]byte, error) {
	// Canonical IPv4, legacy identity and Ed25519 specifiers occupy 65 bytes.
	// The entire encoded prefix including the ntor key is rechecked by readInner.
	tail, ok := bytes.CutPrefix(data, []byte("create2-formats 2\nintroduction-point "))
	line, _, found := bytes.Cut(tail, []byte("\n"))
	if !ok || !found || len(line) != 88 {
		return [20]byte{}, ErrLink
	}
	ids, err := base64.StdEncoding.Strict().DecodeString(string(line))
	if err != nil || len(ids) != 65 {
		return [20]byte{}, ErrLink
	}
	return [20]byte(ids[11:31]), nil
}
