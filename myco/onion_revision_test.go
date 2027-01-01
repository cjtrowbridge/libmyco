// Check encrypted revision reservations independently of directory uploads.
// Only disposable installation records are used in these tests.
package myco

import (
	"bytes"
	"context"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

func TestNET001OnionRevisions(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	local := randomKey()
	n := testNode(t, dir)
	address, err := n.CreateOnionIdentity(ctx, local)
	requireOK(t, err)
	path := filepath.Join(dir, onionRecord)
	disk := func() []byte {
		raw, err := os.ReadFile(path)
		requireOK(t, err)
		return raw
	}
	reserve := func(ctx context.Context, period uint64, want error) [2]uint64 {
		t.Helper()
		n.mu.Lock()
		defer n.mu.Unlock()
		key, values, err := n.reserveOnion(ctx, local, period)
		defer clear(key)
		if err != want || err != nil && (key != nil || values != [2]uint64{}) {
			t.Fatal("reservation", err)
		}
		return values
	}
	original := disk()
	interrupt := func() {
		t.Helper()
		before := disk()
		child, cancel := context.WithCancel(ctx)
		defer cancel()
		reserve(cancelAfterCheck{child, cancel}, 100, context.Canceled)
		if !bytes.Equal(before, disk()) {
			t.Fatal("canceled write")
		}
	}
	interrupt()
	a := reserve(ctx, 100, nil)
	current := disk()
	if len(current) != len(original)+revisionSize || a[0] == 0 || a[1] == 0 {
		t.Fatal("invalid upgrade")
	}
	interrupt()
	requireOK(t, n.Close())
	n = testNode(t, dir)
	after, err := n.OnionAddress(ctx, local)
	if err != nil || after != address {
		t.Fatal("identity changed", err)
	}
	b := reserve(ctx, 100, nil)
	if b[0] <= a[0] || b[1] <= a[1] {
		t.Fatal("restart lost state")
	}
	c := reserve(ctx, 101, nil)
	if c[0] <= b[1] {
		t.Fatal("overlap lost state")
	}
	latest := disk()
	reserve(ctx, 100, ErrDirectory)
	if !bytes.Equal(latest, disk()) {
		t.Fatal("rolled back")
	}
	_, err = n.OnionAddress(ctx, randomKey())
	if err != ErrCredentials {
		t.Fatal("wrong local key")
	}
	for _, raw := range [][]byte{bytes.Clone(latest), bytes.Clone(latest[:localSize]), bytes.Clone(latest[:8])} {
		raw[len(raw)-1] ^= 1
		requireOK(t, os.WriteFile(path, raw, 0600))
		reserve(ctx, 101, ErrCredentials)
		if !bytes.Equal(raw, disk()) {
			t.Fatal("damaged state replaced")
		}
	}
	requireOK(t, os.WriteFile(path, latest, 0600))
	requireOK(t, os.Remove(path))
	reserve(ctx, 101, os.ErrNotExist)
}

func TestSEC001ConcurrentReservations(t *testing.T) {
	n := testNode(t, t.TempDir())
	ctx := t.Context()
	local := randomKey()
	_, err := n.CreateOnionIdentity(ctx, local)
	requireOK(t, err)
	var wg sync.WaitGroup
	var list [16]uint64
	for i := range list {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n.mu.Lock()
			defer n.mu.Unlock()
			key, pair, err := n.reserveOnion(ctx, local, 200)
			clear(key)
			if err != nil {
				t.Error(err)
			}
			list[i] = pair[0]
		}()
	}
	wg.Wait()
	slices.Sort(list[:])
	if len(slices.Compact(list[:])) != 16 {
		t.Fatal("reused revision")
	}
	for _, r := range []onionRevisions{{first: 200, values: [2]uint64{math.MaxUint64, 1}}, {first: 199, values: [2]uint64{1, math.MaxUint64}}} {
		_, err = r.advance(200)
		if err != ErrDirectory {
			t.Fatal("counter overflow")
		}
	}
}

func TestNET003PreparationBoundary(t *testing.T) {
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	local := randomKey()
	_, err := n.CreateOnionIdentity(ctx, local)
	requireOK(t, err)
	check := func(want error) {
		p, err := n.preparePublication(ctx, local, nil, [2]*torlink.Circuit{})
		if p != nil || err != want {
			t.Fatal(err)
		}
	}
	check(ErrDirectory)
	now := time.Now()
	n.acceptEpoch(directory.Snapshot{Consensus: directory.Consensus{ValidAfter: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour)}}, directory.GuardSample{{1}})
	check(ErrDirectory)
	requireOK(t, n.SetSuspended(ctx, true))
	check(ErrSuspended)
	_, err = n.read(onionRecord)
	requireOK(t, err)
}
