// Persist private guard choices and consensus continuity without network use.
// A failed refresh never triggers implicit initialization or a new sample.
package myco

import (
	"context"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

const guardFile = "myco-guards-v1"
const guardLimit = 20

var ErrDirectory = errors.New("myco: directory not accepted")

// TorDirectory supplies offline trust inputs. Provision Authorities separately
// from untrusted consensus and certificate bytes. Do not learn pins from peers.
type TorDirectory struct {
	Authorities  []string
	Certificates map[string][]byte
	Consensus    []byte
}

// DirectoryStatus describes only authenticated time bounds, never reachability.
type DirectoryStatus struct {
	ValidAfter, FreshUntil, ValidUntil time.Time
}

type guardRecord struct {
	last   directory.Consensus
	sample directory.GuardSample
}

func (r guardRecord) encode() []byte {
	plain := binary.BigEndian.AppendUint64(nil, uint64(r.last.ValidAfter.Unix()))
	plain = append(plain, r.last.Digest[:]...)
	for _, id := range r.sample {
		plain = append(plain, id[:]...)
	}
	return plain
}

func (n *Node) guardRecord(aead cipher.AEAD, aad []byte) (guardRecord, error) {
	f, err := n.openLocal(guardFile)
	if err != nil {
		return guardRecord{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > int64(40+20*guardLimit+aead.Overhead()) {
		return guardRecord{}, ErrDirectory
	}
	data, err := io.ReadAll(io.LimitReader(f, info.Size()+1))
	if err != nil || int64(len(data)) != info.Size() {
		return guardRecord{}, ErrStorage
	}
	plain, err := aead.Open(nil, nil, data, aad)
	if err != nil || len(plain) < 60 || len(plain)%20 != 0 {
		return guardRecord{}, ErrDirectory
	}
	defer clear(plain)
	var state guardRecord
	state.last.ValidAfter = time.Unix(int64(binary.BigEndian.Uint64(plain)), 0).UTC()
	copy(state.last.Digest[:], plain[8:40])
	for tail := plain[40:]; len(tail) > 0; tail = tail[20:] {
		state.sample = append(state.sample, [20]byte(tail))
	}
	return state, nil
}

// InitializeTorDirectory pins the host's authority roster on first use.
// Supply a dedicated random 32-byte installation key. Starts no connection.
func (n *Node) InitializeTorDirectory(ctx context.Context, key []byte, input TorDirectory) (DirectoryStatus, error) {
	return n.acceptDirectory(ctx, key, input, true)
}

// RefreshTorDirectory preserves the original sample and rejects missing state.
// The same roster and key must be provided after restarting.
func (n *Node) RefreshTorDirectory(ctx context.Context, key []byte, input TorDirectory) (DirectoryStatus, error) {
	return n.acceptDirectory(ctx, key, input, false)
}

func (n *Node) acceptDirectory(ctx context.Context, key []byte, input TorDirectory, initialize bool) (DirectoryStatus, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	var empty DirectoryStatus
	err := n.check(ctx)
	if err != nil {
		return empty, err
	}
	aead, err := protection(key)
	if err != nil {
		return empty, err
	}
	if len(input.Authorities) == 0 || len(input.Authorities) > 32 {
		return empty, ErrDirectory
	}
	pins := slices.Clone(input.Authorities)
	for _, id := range pins {
		if len(id) != 40 {
			return empty, ErrDirectory
		}
	}
	slices.Sort(pins)
	aad := []byte(guardFile + strings.Join(pins, ""))
	var state guardRecord
	if initialize {
		_, err = os.Lstat(n.path() + "/" + guardFile)
		if err == nil {
			return empty, os.ErrExist
		}
		if !errors.Is(err, os.ErrNotExist) {
			return empty, ErrStorage
		}
	} else {
		state, err = n.guardRecord(aead, aad)
		if err != nil {
			return empty, err
		}
	}
	now := time.Now().UTC()
	snapshot, err := directory.Authenticate(input.Consensus, pins, input.Certificates, now, state.last)
	if err != nil {
		return empty, ErrDirectory
	}
	if initialize {
		state.sample, err = snapshot.InitialGuards(now)
	} else {
		_, err = snapshot.Listed(now, state.sample)
	}
	if err != nil {
		return empty, ErrDirectory
	}
	err = ctx.Err()
	if err != nil {
		return empty, err
	}
	if initialize || snapshot.Digest != state.last.Digest {
		state.last = snapshot.Consensus
		plain := state.encode()
		defer clear(plain)
		encrypted := aead.Seal(nil, nil, plain, aad)
		if initialize {
			err = n.save(ctx, guardFile, encrypted)
		} else {
			err = n.replaceGuards(ctx, encrypted)
		}
		if err != nil {
			return empty, err
		}
	}
	return DirectoryStatus{snapshot.ValidAfter, snapshot.FreshUntil, snapshot.ValidUntil}, nil
}

func (n *Node) replaceGuards(ctx context.Context, data []byte) error {
	tmp, err := os.CreateTemp(n.path(), ".myco-stage-")
	if err != nil {
		return ErrStorage
	}
	defer os.Remove(tmp.Name())
	err = stage(ctx, tmp, data)
	if err != nil {
		return err
	}
	err = os.Rename(tmp.Name(), n.path()+"/"+guardFile)
	if err != nil || n.dir.Sync() != nil {
		return ErrStorage
	}
	return nil
}
