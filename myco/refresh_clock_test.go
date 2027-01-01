//go:build go1.25

// Drive the signed freshness deadline without sockets or real sleeps.
// Bound one guard update and interrupt it at each local handoff.
package myco

import (
	"bytes"
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

func TestNET001ScheduledDirectory(t *testing.T) {
	for _, mode := range []string{"advance", "same", "denied", "timeout", "suspend", "cancel", "replace", "close", "wrong", "missing", "busy", "stall", "expired", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				scheduledDirectory(t, mode)
			})
		})
	}
}

func scheduledDirectory(t *testing.T, mode string) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	n := testNode(t, t.TempDir())
	lab := torlab.New(t)
	key := randomKey()
	trust := TorDirectory{Authorities: []string{lab.Pin}, Certificates: map[string][]byte{lab.Pin: []byte(lab.Cert)}, Consensus: []byte(lab.Consensus)}
	if mode == "advance" || mode == "replace" {
		trust.Consensus = []byte(lab.Previous)
	}
	start, err := n.InitializeTorDirectory(ctx, key, trust)
	requireOK(t, err)
	old := n.directory
	began := time.Now()
	due := start.FreshUntil
	var disposable []byte
	requests, sources := 0, 0
	unlock := func(wait context.Context) ([]byte, error) {
		disposable = bytes.Clone(key)
		switch mode {
		case "timeout":
			<-wait.Done()
			return disposable, wait.Err()
		case "denied":
			return disposable, ErrCredentials
		case "wrong":
			disposable[0] ^= 1
		}
		return disposable, nil
	}
	source := func(wait context.Context, digest [32]byte) (map[[32]byte][]byte, torlink.GuardStream, error) {
		sources++
		if digest != old.Digest || time.Now().Before(due) || sources != 1 {
			t.Fatal("early or repeated source")
		}
		switch mode {
		case "missing":
			return nil, nil, nil
		case "replace":
			trust.Consensus = []byte(lab.Consensus)
			_, err := n.RefreshTorDirectory(ctx, key, trust)
			requireOK(t, err)
			if wait.Err() == nil {
				t.Fatal("replacement retained old worker")
			}
		}
		open := func(attempt context.Context, index int) (net.Conn, error) {
			requests++
			if index != 0 || requests > 2 {
				t.Fatal("unexpected guard")
			}
			if mode == "stall" || mode == "expiry" {
				<-attempt.Done()
				return nil, attempt.Err()
			}
			if requests == 1 {
				return lab.Stream(t, index, sendConsensus(lab.Consensus, nil)), nil
			}
			return lab.Stream(t, index, sendDirectoryBody("/tor/keys/all", lab.Cert, nil)), nil
		}
		return lab.Docs, open, nil
	}
	if mode == "suspend" || mode == "cancel" || mode == "close" || mode == "busy" {
		time.AfterFunc(time.Minute, func() {
			switch mode {
			case "suspend":
				requireOK(t, n.SetSuspended(ctx, true))
				requireOK(t, n.SetSuspended(ctx, false))
			case "close":
				requireOK(t, n.Close())
			case "busy":
				_, err := n.scheduleRefresh(ctx, trust.Authorities, unlock, source)
				if err != ErrDirectory {
					t.Error("duplicate scheduled")
				}
				_, err = n.RefreshTorDirectory(ctx, key, trust)
				requireOK(t, err)
			default:
				cancel()
			}
		})
	}
	if mode == "expired" || mode == "expiry" {
		delay := time.Until(start.ValidUntil)
		if mode == "expiry" {
			delay -= time.Second
		}
		time.Sleep(delay)
	}
	status, err := n.scheduleRefresh(ctx, trust.Authorities, unlock, source)
	if n.bootstrapCancel != nil || disposable != nil && [32]byte(disposable) != [32]byte{} {
		t.Fatal("key or reservation retained")
	}
	switch mode {
	case "advance", "same", "busy":
		if err != nil || requests != 2 || n.directory.Digest != lab.Snapshot.Digest || !time.Now().Equal(due) || status.ValidAfter != lab.Snapshot.ValidAfter || (n.directory == old) != (mode != "advance") {
			t.Fatal("refresh", err, requests, time.Now(), due)
		}
	case "stall", "expiry":
		end := due.Add(15 * time.Second)
		if mode == "expiry" {
			end = start.ValidUntil
		}
		if err == nil || status != (DirectoryStatus{}) || n.directory != old || requests != 1 || !time.Now().Equal(end) {
			t.Fatal("stalled guard", err, requests, time.Now(), end)
		}
	case "expired":
		if err != ErrDirectory || sources != 0 || disposable != nil {
			t.Fatal("expired work", err)
		}
	case "suspend", "cancel", "close":
		if err != context.Canceled || sources != 0 || time.Since(began) != time.Minute {
			t.Fatal("late wakeup", err)
		}
	default:
		if err == nil || requests != 0 || status != (DirectoryStatus{}) || (n.directory == old) != (mode != "replace") {
			t.Fatal("accepted invalid work", mode, err, requests)
		}
		if mode == "timeout" && (err != context.DeadlineExceeded || time.Since(due) != time.Minute) {
			t.Fatal("key deadline")
		}
	}
}

func TestNET003ScheduleInputs(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	n := testNode(t, t.TempDir())
	unlock := func(context.Context) ([]byte, error) {
		t.Fatal("unexpected unlock")
		return nil, nil
	}
	source := func(context.Context, [32]byte) (map[[32]byte][]byte, torlink.GuardStream, error) {
		t.Fatal("unexpected source")
		return nil, nil, nil
	}
	_, err := n.scheduleRefresh(ctx, nil, unlock, source)
	if err != ErrDirectory {
		t.Fatal("absent pins")
	}
	cancel()
	_, err = n.scheduleRefresh(ctx, []string{"pin"}, unlock, source)
	if err != context.Canceled {
		t.Fatal("ignored interruption")
	}
}

// Renew while both service slots wait. This exercises a guard-driven
// replacement rather than injecting the new snapshot through the host API.
func TestNET001TimedRollover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := testNode(t, t.TempDir())
		lab := torlab.New(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		guard, keys := randomKey(), randomKey()
		address, err := n.CreateOnionIdentity(ctx, keys)
		requireOK(t, err)
		trust := TorDirectory{Authorities: []string{lab.Pin}, Certificates: map[string][]byte{lab.Pin: []byte(lab.Cert)}, Consensus: []byte(lab.Previous)}
		initial, err := n.InitializeTorDirectory(ctx, guard, trust)
		requireOK(t, err)
		first := n.directory.Digest
		delivered := make(chan []byte, 32)
		source := func(_ context.Context, digest [32]byte) (map[[32]byte][]byte, torlink.GuardStream, error) {
			if digest != first && digest != lab.Snapshot.Digest {
				t.Fatal("unknown directory")
			}
			calls := 0
			return lab.Docs, func(wait context.Context, index int) (net.Conn, error) {
				calls++
				if index != 0 || calls > 20 {
					t.Fatal("unexpected guard work")
				}
				if calls <= 2 {
					return lab.Stream(t, -1, ackIntroduction), nil
				}
				if calls <= 18 {
					return lab.Stream(t, -1, receiveDescriptor(delivered, false)), nil
				}
				if digest != first {
					cancel()
					return nil, wait.Err()
				}
				return lab.Stream(t, -1, nil), nil
			}, nil
		}
		done := make(chan error, 1)
		time.AfterFunc(time.Second, func() {
			open := func(_ context.Context, digest [32]byte) (map[[32]byte][]byte, torlink.GuardStream, error) {
				if digest != first || len(delivered) != 16 {
					return nil, nil, ErrDirectory
				}
				calls := 0
				return lab.Docs, func(_ context.Context, index int) (net.Conn, error) {
					calls++
					if calls == 1 {
						return lab.Stream(t, index, sendConsensus(lab.Consensus, nil)), nil
					}
					return lab.Stream(t, index, sendDirectoryBody("/tor/keys/all", lab.Cert, nil)), nil
				}, nil
			}
			_, err := n.scheduleRefresh(ctx, trust.Authorities, func(context.Context) ([]byte, error) {
				return bytes.Clone(guard), nil
			}, open)
			done <- err
		})
		err = n.hostDocuments(ctx, func(context.Context) ([]byte, error) {
			return bytes.Clone(keys), nil
		}, source)
		requireOK(t, <-done)
		if err != context.Canceled || len(delivered) != 32 || n.directory.Digest != lab.Snapshot.Digest || n.serviceCancel != nil || n.bootstrapCancel != nil {
			t.Fatal("timed rollover", err, len(delivered))
		}
		checkRollover(t, lab, address, initial.ValidAfter, 2, delivered)
	})
}
