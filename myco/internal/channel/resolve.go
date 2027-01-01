// Bind the one supported introduction to independently authenticated directory data.
// Treat the signed service's link specifiers as hints, never dial targets.
package channel

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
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
	id, err := introIdentity(data)
	if err != nil {
		return Introduction{}, err
	}
	index, hop, err := s.Introduction(now, id, docs)
	if err != nil {
		return Introduction{}, ErrLink
	}
	offer, err := p.readInner(data, signer, hop, now)
	if err != nil {
		return Introduction{}, err
	}
	return Introduction{index, seq, offer, sha256.Sum256(raw)}, nil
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
