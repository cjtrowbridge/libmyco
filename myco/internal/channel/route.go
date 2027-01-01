// Select a protocol client route from local policy, never inbound requests.
// A failed pinned onion attempt cannot change its destination on retry.
package channel

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// LocalPeer is supplied by the initiating client, never a referral parser.
// Onion holds the current authenticated period subcredential. A configured
// onion without one is unavailable, even with public compatibility enabled.
type LocalPeer struct {
	Key, Onion        [32]byte
	Pinned, PublicTCP bool
	IPv4              netip.Addr
	Hostname          string
}

type Route struct {
	mu       sync.Mutex
	peer     LocalPeer
	port     string
	expires  time.Time
	attempts int
	complete bool
}

func publicIP(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	a := ip.As4()
	if a[0] == 0 || a[0] >= 240 || a[0] == 100 && a[1]>>6 == 1 || a[0] == 198 && a[1]>>1 == 9 {
		return false
	}
	switch [3]byte(a[:]) {
	case [3]byte{192, 0, 0}, [3]byte{192, 0, 2}, [3]byte{192, 31, 196}, [3]byte{192, 52, 193}, [3]byte{192, 88, 99}, [3]byte{192, 175, 48}, [3]byte{198, 51, 100}, [3]byte{203, 0, 113}:
		return false
	}
	return true
}

// Only canonical lower-case DNS names paired with a pinned IPv4 address.
// No local lookup, suffix expansion, redirect or alternate address.
func hostname(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	var last string
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
		last = label
	}
	switch last {
	case "onion", "local", "localhost", "internal", "arpa", "invalid", "test", "alt", "lan", "home":
		return false
	}
	return last[0] >= 'a' && last[0] <= 'z'
}

func plan(local LocalPeer, port string) (*Route, error) {
	if local.Key == [32]byte{} || port != blockPort && port != chatPort {
		return nil, ErrLink
	}
	if local.Pinned || local.Onion != [32]byte{} {
		if local.Onion == [32]byte{} {
			return nil, ErrLink
		}
		local = LocalPeer{Key: local.Key, Onion: local.Onion, Pinned: true}
	} else if !local.PublicTCP || !publicIP(local.IPv4) || local.Hostname != "" && !hostname(local.Hostname) {
		return nil, ErrLink
	}
	return &Route{peer: local, port: port, expires: time.Now().Add(30 * time.Second)}, nil
}

// permits runs under the circuit lock. Only signed terminal relay hints
// may authorize a third-party TCP attempt. Hints cannot imply success.
func (r *Route) permits(c *Circuit, now time.Time) bool {
	if r.peer.Pinned {
		return len(c.layers) == 4 && c.role == 37 && c.onion == r.peer.Onion
	}
	if !r.peer.PublicTCP || len(c.layers) != 3 || c.role != 0 || !now.Before(c.validUntil) {
		return false
	}
	return r.port == blockPort && c.endpoint.IPFSClient || r.port == chatPort && c.endpoint.ToxClient
}

// attempt consumes a bounded attempt before running a protocol operation.
// The caller holds the circuit lock. A successful operation seals the route.
func (r *Route) attempt(ctx context.Context, c *Circuit, port string, key [32]byte, operation func() error) error {
	if !r.mu.TryLock() {
		return ErrLink
	}
	defer r.mu.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	now := time.Now()
	if c == nil || r.complete || r.attempts >= 2 || port != r.port || key != r.peer.Key || !now.Before(r.expires) || !r.permits(c, now) {
		return ErrLink
	}
	r.attempts++
	err := operation()
	r.complete = err == nil
	return err
}
