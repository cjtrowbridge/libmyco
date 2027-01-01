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

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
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
	return n.acceptDirectory(ctx, key, input, true, nil)
}

// RefreshTorDirectory preserves the original sample and rejects missing state.
// The same roster and key must be provided after restarting.
func (n *Node) RefreshTorDirectory(ctx context.Context, key []byte, input TorDirectory) (DirectoryStatus, error) {
	return n.acceptDirectory(ctx, key, input, false, nil)
}

func (n *Node) acceptDirectory(ctx context.Context, key []byte, input TorDirectory, initialize bool, expected *directory.Consensus) (DirectoryStatus, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	var empty DirectoryStatus
	err := n.check(ctx)
	if err != nil {
		return empty, err
	}
	if expected != nil && (!n.current(expected, time.Now()) || n.suspended) {
		return empty, ErrDirectory
	}
	aead, pins, aad, err := guardProtection(key, input.Authorities)
	if err != nil {
		return empty, err
	}
	state, err := n.priorGuards(aead, aad, initialize)
	if err != nil {
		return empty, err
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
			err = n.replaceLocal(ctx, guardFile, encrypted)
		}
		if err != nil {
			return empty, err
		}
	}
	n.acceptEpoch(snapshot, state.sample)
	return DirectoryStatus{snapshot.ValidAfter, snapshot.FreshUntil, snapshot.ValidUntil}, nil
}

// Replace the circuit owner only after the signed checkpoint is durable.
func (n *Node) acceptEpoch(next directory.Snapshot, sample directory.GuardSample) {
	if n.bootstrapCancel != nil {
		n.bootstrapCancel()
	}
	if !n.suspended {
		previous := n.directory
		n.directory = n.transport.Install(next, sample)
		if n.update != nil && previous != n.directory {
			n.update.cancel()
		}
		if n.serviceCancel != nil && previous != n.directory {
			n.serviceCancel()
		}
	}
}

func guardProtection(key []byte, authorities []string) (cipher.AEAD, []string, []byte, error) {
	aead, err := protection(key)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(authorities) == 0 || len(authorities) > 32 {
		return nil, nil, nil, ErrDirectory
	}
	pins := slices.Clone(authorities)
	for _, id := range pins {
		if !directory.Fingerprint(id) {
			return nil, nil, nil, ErrDirectory
		}
	}
	slices.Sort(pins)
	if len(slices.Compact(pins)) != len(pins) {
		return nil, nil, nil, ErrDirectory
	}
	aad := []byte(guardFile + strings.Join(pins, ""))
	return aead, pins, aad, nil
}

// refreshFromGuard requires an already verified live checkpoint. Release the
// node lock for all stream operations and reject late work after retirement.
func (n *Node) refreshFromGuard(ctx context.Context, key []byte, trust TorDirectory, docs map[[32]byte][]byte, open torlink.GuardStream) (DirectoryStatus, error) {
	epoch, err := n.refreshEpoch(ctx, key, trust.Authorities)
	if err != nil {
		return DirectoryStatus{}, err
	}
	trust.Consensus, err = n.transport.Consensus(ctx, epoch, docs, open)
	if err != nil {
		return DirectoryStatus{}, err
	}
	if trust.Certificates == nil {
		trust.Certificates, err = n.transport.Certificates(ctx, epoch, docs, open, trust.Authorities)
		if err != nil {
			return DirectoryStatus{}, err
		}
	}
	return n.acceptDirectory(ctx, key, trust, false, epoch)
}

func (n *Node) refreshEpoch(ctx context.Context, key []byte, authorities []string) (*directory.Consensus, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.serving(ctx)
	if err != nil {
		return nil, err
	}
	aead, _, aad, err := guardProtection(key, authorities)
	if err != nil {
		return nil, err
	}
	state, err := n.guardRecord(aead, aad)
	if err != nil {
		return nil, err
	}
	if !n.current(n.directory, time.Now()) || state.last.Digest != n.directory.Digest {
		return nil, ErrDirectory
	}
	return n.directory, nil
}

func (n *Node) priorGuards(aead cipher.AEAD, aad []byte, initialize bool) (guardRecord, error) {
	if !initialize {
		return n.guardRecord(aead, aad)
	}
	_, err := os.Lstat(n.path() + "/" + guardFile)
	if err == nil {
		return guardRecord{}, os.ErrExist
	}
	if !errors.Is(err, os.ErrNotExist) {
		return guardRecord{}, ErrStorage
	}
	return guardRecord{}, nil
}
