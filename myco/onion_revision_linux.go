// Reserve descriptor revisions atomically with the installation identity.
// No revision or decrypted service key is returned through the public API.
package myco

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"math"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
)

const onionVersion2 = "myco/onion/2"
const revisionSize = 24

type onionRevisions struct {
	first  uint64
	values [2]uint64
}

func (r onionRevisions) advance(first uint64) (onionRevisions, error) {
	if first < r.first || first == math.MaxUint64 {
		return onionRevisions{}, ErrDirectory
	}
	next := onionRevisions{first: first}
	for i := range next.values {
		var raw [8]byte
		rand.Read(raw[:])
		draw := binary.BigEndian.Uint64(raw[:])
		offset := first - r.first + uint64(i)
		if offset < 2 && r.values[offset] != 0 {
			increment := 1 + (draw & 0xffff)
			if r.values[offset] > math.MaxUint64-increment {
				return onionRevisions{}, ErrDirectory
			}
			next.values[i] = r.values[offset] + increment
		} else {
			next.values[i] = 1 + (draw >> 2)
		}
	}
	return next, nil
}

func (n *Node) onionState(ctx context.Context, local []byte) (ed25519.PrivateKey, onionRevisions, error) {
	var r onionRevisions
	f, err := n.openLocal(onionRecord)
	if err != nil {
		return nil, r, err
	}
	defer f.Close()
	data, err := readSizedRecord(f, revisionSize)
	if err != nil {
		return nil, r, err
	}
	err = ctx.Err()
	if err != nil {
		return nil, r, err
	}
	if len(data) == localSize {
		_, priv, err := unseal(onionHeader, data, local)
		return priv, r, err
	}
	aead, err := protection(local)
	if err != nil || string(data[:len(onionVersion2)]) != onionVersion2 {
		return nil, r, ErrCredentials
	}
	const offset = len(onionVersion2) + 32
	plain, err := aead.Open(nil, nil, data[offset:], data[:offset])
	if err != nil {
		return nil, r, ErrCredentials
	}
	defer clear(plain)
	priv := ed25519.NewKeyFromSeed(plain[:32])
	r.first = binary.BigEndian.Uint64(plain[32:])
	r.values[0] = binary.BigEndian.Uint64(plain[40:])
	r.values[1] = binary.BigEndian.Uint64(plain[48:])
	if [32]byte(priv[32:]) != [32]byte(data[len(onionVersion2):]) || r.values[0] == 0 || r.values[1] == 0 {
		clear(priv)
		return nil, onionRevisions{}, ErrCredentials
	}
	return priv, r, nil
}

// Caller holds the node lock. A failure after replacement may consume a
// revision, but must never expose an uncommitted descriptor.
func (n *Node) reserveOnion(ctx context.Context, local []byte, first uint64) (ed25519.PrivateKey, [2]uint64, error) {
	priv, last, err := n.onionState(ctx, local)
	if err != nil {
		return nil, [2]uint64{}, err
	}
	next, err := last.advance(first)
	if err != nil {
		clear(priv)
		return nil, [2]uint64{}, err
	}
	var plain [32 + revisionSize]byte
	copy(plain[:], priv[:32])
	binary.BigEndian.PutUint64(plain[32:], next.first)
	binary.BigEndian.PutUint64(plain[40:], next.values[0])
	binary.BigEndian.PutUint64(plain[48:], next.values[1])
	header := append([]byte(onionVersion2), priv[32:]...)
	aead, _ := protection(local)
	sealed := aead.Seal(nil, nil, plain[:], header)
	clear(plain[:])
	err = n.replaceLocal(ctx, onionRecord, append(header, sealed...))
	if err != nil {
		clear(priv)
		return nil, [2]uint64{}, err
	}
	return priv, next.values, nil
}

// preparePublication is internal. Both registrations must be owned by this
// node. A failed preparation burns the reserved values without sending.
func (n *Node) preparePublication(ctx context.Context, local []byte, docs map[[32]byte][]byte, intros [2]*torlink.Circuit) (*torlink.Publication, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.serving(ctx)
	if err != nil {
		return nil, err
	}
	epoch := n.directory
	if !n.current(epoch, time.Now()) {
		return nil, ErrDirectory
	}
	periods, err := n.transport.UploadPeriods(epoch)
	if err != nil {
		return nil, ErrDirectory
	}
	key, values, err := n.reserveOnion(ctx, local, periods[0])
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return n.transport.Publication(epoch, docs, key, values, intros)
}
