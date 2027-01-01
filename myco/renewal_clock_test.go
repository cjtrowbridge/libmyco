//go:build go1.25

// Exercise the actual renewal and maintenance timers with virtual time.
// An interrupted upload keeps its introductions until local cancellation.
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

func TestNET001ScheduledRenewal(t *testing.T) {
	for _, mode := range []string{"deny", "replace", "partial", "outage"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				scheduledRenewal(t, mode)
			})
		})
	}
}

func scheduledRenewal(t *testing.T, mode string) {
	n, lab, local := renewalNode(t)
	start := time.Now()
	count, calls := 0, 0
	var key []byte
	unlock := func(context.Context) ([]byte, error) {
		count++
		if count > 1 && mode == "deny" {
			return nil, ErrCredentials
		}
		key = bytes.Clone(local)
		return key, nil
	}
	delivered := make(chan []byte, 32)
	open := func(ctx context.Context, index int) (net.Conn, error) {
		calls++
		if index != 0 || calls > 39 || ctx.Err() != nil {
			t.Fatal("unexpected open", calls, index)
		}
		step := (calls-1)%20 + 1
		if step <= 2 {
			return lab.Stream(t, -1, func(p *torlab.Terminal) error {
				_, err := p.Read(32)
				if err != nil {
					return err
				}
				return p.Send(38, []byte{0})
			}), nil
		}
		if [32]byte(key) != [32]byte{} {
			t.Fatal("unlock retained after signing")
		}
		if calls == 39 || mode == "outage" || mode == "partial" && calls == 4 {
			return nil, ErrDirectory
		}
		if step <= 18 && (mode != "partial" || calls == 3) {
			return lab.Stream(t, -1, receiveDescriptor(delivered, false)), nil
		}
		return lab.Stream(t, -1, nil), nil
	}
	ctx := t.Context()
	if mode == "partial" {
		limited, cancel := context.WithTimeout(ctx, 20*time.Minute)
		defer cancel()
		ctx = limited
	}
	err := n.runService(ctx, unlock, lab.Docs, open)
	elapsed := time.Since(start)
	t.Log(err, count, calls, len(delivered), elapsed)
	if mode == "outage" {
		if err != torlink.ErrLink || count != 1 || calls != 3 || len(delivered) != 0 || elapsed != 0 {
			t.Fatal("unattempted publication served")
		}
		return
	}
	if mode == "partial" {
		if err != context.DeadlineExceeded || elapsed != 20*time.Minute || count != 1 || calls != 6 || len(delivered) != 1 {
			t.Fatal("uncertain publication")
		}
		return
	}
	if elapsed < time.Hour || elapsed >= 2*time.Hour || count != 2 {
		t.Fatal("renewal schedule")
	}
	if mode == "deny" {
		if err != ErrCredentials || calls != 20 || len(delivered) != 16 {
			t.Fatal("retained credential")
		}
		return
	}
	if err != torlink.ErrLink || calls != 39 || len(delivered) != 32 {
		t.Fatal("replacement dispatch")
	}
	first := <-delivered
	for range 15 {
		<-delivered
	}
	if bytes.Equal(first, <-delivered) {
		t.Fatal("reused descriptor")
	}
}

func TestDSC002ScheduledRouting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		publishedPair(t, "routing")
	})
}

func TestREP003ScheduledReplica(t *testing.T) {
	for _, mode := range []string{"follow-complete", "follow-unfollow", "follow-lock", "follow-epoch", "follow-suspend", "follow-withdraw"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				publishedPair(t, mode)
			})
		})
	}
}

func TestNET003RelayShutdown(t *testing.T) {
	for _, cut := range []int{1, 3, 20, 0} {
		synctest.Test(t, func(t *testing.T) {
			host, lab, local := renewalNode(t)
			calls := 0
			delivered := make(chan []byte, 16)
			open := func(ctx context.Context, index int) (net.Conn, error) {
				calls++
				if calls == cut {
					return nil, torlab.ErrLink
				}
				if index != 0 || calls > 20 {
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
				return lab.Stream(t, -1, nil), nil
			}
			unlock := func(context.Context) ([]byte, error) {
				return local, nil
			}
			pair := [2][32]byte{public([32]byte(randomKey())), public([32]byte(randomKey()))}
			start := time.Now()
			err := host.runRelay(t.Context(), unlock, lab.Docs, open, [32]byte(randomKey()), pair, false)
			if err == nil || host.serviceCancel != nil || [32]byte(local) != [32]byte{} {
				t.Fatal("failed cleanup", err)
			}
			if cut == 0 {
				if calls != 20 || time.Since(start) != 15*time.Second {
					t.Fatal("idle limit", calls, time.Since(start))
				}
			} else if calls != cut || time.Since(start) != 0 {
				t.Fatal("retry after outage")
			}
		})
	}
}
