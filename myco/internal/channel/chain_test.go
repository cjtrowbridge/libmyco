// Build a complete synthetic input from a pinned authority to the client link.
// Keys and certificates exist only for this isolated test.
package channel

import (
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

func signedPath(t *testing.T, hops [3]directory.Hop) directory.Path {
	s, docs := signedSnapshot(t, hops[:])
	now := time.Now()
	var raw [3][]byte
	for i := range raw {
		raw[i] = docs[s.Relays[i].Descriptor]
	}
	sample, err := s.InitialGuards(now)
	if err != nil {
		t.Fatal(err)
	}
	path, err := s.StablePath(now, sample, [3]int{0, 1, 2}, raw)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func signedSnapshot(t *testing.T, hops []directory.Hop) (directory.Snapshot, map[[32]byte][]byte) {
	return snapshotFixture(t, hops, nil)
}

func CheckpointFixture(t *testing.T, check func(*testing.T, string, string, string, string, string)) {
	_, hops := endpoints(t, makeKey(t))
	snapshotFixture(t, hops[:], check)
}
