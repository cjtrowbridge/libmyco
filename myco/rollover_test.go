// Replace a signed directory with a guard acquisition pending.
// Verify the replacement cannot inherit the old stream source or slot.
package myco

import (
	"bytes"
	"context"
	"encoding/base32"
	"maps"
	"net"
	"strings"
	"testing"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

func TestNET001DocumentRollover(t *testing.T) {
	for _, mode := range []string{"replace", "incomplete", "revoked", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			lab := torlab.New(t)
			n := testNode(t, t.TempDir())
			keys, guard := randomKey(), randomKey()
			address, err := n.CreateOnionIdentity(ctx, keys)
			requireOK(t, err)
			trust := TorDirectory{Authorities: []string{lab.Pin}, Certificates: map[string][]byte{lab.Pin: []byte(lab.Cert)}, Consensus: []byte(lab.Previous)}
			initial, err := n.InitializeTorDirectory(ctx, guard, trust)
			requireOK(t, err)
			first := n.directory.Digest
			delivered := make(chan []byte, 32)
			sources, signatures := 0, 0
			unlock := func(context.Context) ([]byte, error) {
				signatures++
				return bytes.Clone(keys), nil
			}
			source := func(worker context.Context, digest [32]byte) (map[[32]byte][]byte, torlink.GuardStream, error) {
				sources++
				round := sources
				if round > 2 || round == 1 && digest != first || round == 2 && digest != lab.Snapshot.Digest {
					t.Fatal("directory binding")
				}
				calls := 0
				open := func(wait context.Context, index int) (net.Conn, error) {
					calls++
					if index != 0 || calls > 19 || wait.Err() != nil || sources != round {
						t.Fatal("unexpected stream")
					}
					if calls <= 2 {
						return lab.Stream(t, -1, func(p *torlab.Terminal) error {
							_, err := p.Read(32)
							if err != nil {
								return err
							}
							return p.Send(38, []byte{0})
						}), nil
					}
					if calls <= 18 {
						return lab.Stream(t, -1, receiveDescriptor(delivered, false)), nil
					}
					if round == 2 {
						cancel()
						return nil, wait.Err()
					}
					_, err := n.RefreshTorDirectory(ctx, guard, trust)
					requireOK(t, err)
					requireOK(t, wait.Err())
					trust.Consensus = []byte(lab.Consensus)
					_, err = n.RefreshTorDirectory(ctx, guard, trust)
					requireOK(t, err)
					if wait.Err() == nil || worker.Err() == nil {
						t.Fatal("old work retained")
					}
					if mode == "revoked" {
						requireOK(t, n.SetSuspended(ctx, true))
						requireOK(t, n.SetSuspended(ctx, false))
						_, err = n.RefreshTorDirectory(ctx, guard, trust)
						requireOK(t, err)
					}
					if mode == "cancel" {
						cancel()
					}
					return nil, wait.Err()
				}
				if round == 2 && mode == "incomplete" {
					docs := maps.Clone(lab.Docs)
					delete(docs, lab.Snapshot.Relays[6].Descriptor)
					return docs, open, nil
				}
				return lab.Docs, open, nil
			}
			err = n.hostDocuments(ctx, unlock, source)
			wantSources, wantSigns := 1, 1
			if mode == "replace" || mode == "incomplete" {
				wantSources = 2
			}
			if mode == "replace" {
				wantSigns = 2
			}
			expected := error(context.Canceled)
			if mode == "incomplete" {
				expected = ErrDirectory
			}
			if err != expected || sources != wantSources || signatures != wantSigns || len(delivered) != 16*wantSigns || n.serviceCancel != nil {
				t.Fatal("rollover", err, sources, signatures, len(delivered))
			}
			checkRollover(t, lab, address, initial.ValidAfter, wantSigns, delivered)
		})
	}
}

func checkRollover(t *testing.T, lab *torlab.Lab, address string, first time.Time, rounds int, delivered <-chan []byte) {
	pub, err := base32.StdEncoding.DecodeString(strings.ToUpper(strings.TrimSuffix(address, ".onion")))
	requireOK(t, err)
	revisions := make(map[uint64]uint64)
	for _, start := range []time.Time{first, lab.Snapshot.ValidAfter}[:rounds] {
		day := uint64(start.Unix() / 86400)
		for _, number := range []uint64{day - 1, day} {
			doc := <-delivered
			for range 7 {
				if !bytes.Equal(doc, <-delivered) {
					t.Fatal("inconsistent replicas")
				}
			}
			period, err := torlink.Derive([32]byte(pub), number)
			requireOK(t, err)
			previous := revisions[number]
			for _, index := range []int{2, 3} {
				_, hop, err := lab.Snapshot.Introduction(time.Now(), lab.Snapshot.Relays[index].Identity, lab.Docs)
				requireOK(t, err)
				_, revision, err := period.ReadDescriptor(doc, &previous, hop, time.Now())
				if err == nil {
					revisions[number] = revision
					break
				}
			}
			if revisions[number] <= previous {
				t.Fatal("unverified or stale publication")
			}
		}
	}
}

func TestNET003DocumentSource(t *testing.T) {
	n, lab, key := renewalNode(t)
	ctx := t.Context()
	unlock := func(context.Context) ([]byte, error) {
		t.Fatal("unexpected unlock")
		return key, nil
	}
	if n.hostDocuments(ctx, unlock, nil) != ErrDirectory {
		t.Fatal("nil source")
	}
	for _, mode := range []string{"denied", "missing", "invalid"} {
		source := func(context.Context, [32]byte) (map[[32]byte][]byte, torlink.GuardStream, error) {
			if mode == "denied" {
				return nil, nil, ErrCredentials
			}
			if mode == "missing" {
				return lab.Docs, nil, nil
			}
			return nil, func(context.Context, int) (net.Conn, error) {
				t.Fatal("invalid cache used")
				return nil, ErrDirectory
			}, nil
		}
		if n.hostDocuments(ctx, unlock, source) == nil || n.serviceCancel != nil {
			t.Fatal("source failure")
		}
	}
	requireOK(t, n.SetSuspended(ctx, true))
	if n.hostDocuments(ctx, unlock, func(context.Context, [32]byte) (map[[32]byte][]byte, torlink.GuardStream, error) {
		t.Fatal("suspended worker")
		return nil, nil, nil
	}) != ErrSuspended {
		t.Fatal("suspension")
	}
}
