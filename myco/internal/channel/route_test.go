// Check local route selection and retry without emitting network traffic.
// Synthetic keys and public-looking literals are inputs to policy only.
package channel

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestNET001Destinations(t *testing.T) {
	p := LocalPeer{Key: [32]byte{1}, PublicTCP: true}
	for _, ip := range []string{"::", "::1", "::ffff:8.8.8.8", "0.0.0.1", "127.0.0.1", "10.1.1.1", "100.72.5.9", "169.254.169.254", "172.16.0.1", "192.168.0.1", "192.0.0.9", "192.0.2.1", "192.31.196.1", "192.52.193.1", "192.88.99.1", "192.175.48.1", "198.19.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255"} {
		p.IPv4 = netip.MustParseAddr(ip)
		_, err := plan(p, blockPort)
		if err != ErrLink {
			t.Fatal(ip)
		}
	}
	p.IPv4 = netip.MustParseAddr("8.8.8.8")
	for _, name := range []string{"LOCALHOST", "localhost", "a.localhost", "a.onion", "x.local", "10.1.2.3", "1.2.3.4:9001", "a.b.", "a..b", "a.-b", "a-.b", "a.a\x00", "https://a.com", "a.1", "a.arpa", "a.internal", "a.b@foo.org", strings.Repeat("a", 64) + ".org", strings.Repeat("x.", 127) + "org"} {
		p.Hostname = name
		_, err := plan(p, chatPort)
		if err != ErrLink {
			t.Fatal(name)
		}
	}
	p.Hostname = "peer-1.example.org"
	for _, port := range []string{blockPort, chatPort} {
		_, err := plan(p, port)
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := plan(p, ":80\x00")
	if err != ErrLink {
		t.Fatal("arbitrary port")
	}
	p.PublicTCP = false
	_, err = plan(p, chatPort)
	if err != ErrLink {
		t.Fatal("no consent")
	}
	p.PublicTCP = true
	p.Pinned = true
	_, err = plan(p, chatPort)
	if err != ErrLink {
		t.Fatal("unresolved onion used public route")
	}
}

func TestNET003PinnedRetry(t *testing.T) {
	ctx := t.Context()
	local := LocalPeer{Key: [32]byte{1}, Onion: [32]byte{2}, PublicTCP: true, IPv4: netip.MustParseAddr("8.8.8.8")}
	r, err := plan(local, blockPort)
	if err != nil || r.peer.PublicTCP || r.peer.IPv4.IsValid() {
		t.Fatal("fallback retained")
	}
	var count int
	fail := func() error {
		count++
		return ErrLink
	}
	c := &Circuit{role: 37, layers: make([]layer, 4), onion: local.Onion}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if r.attempt(canceled, c, blockPort, local.Key, fail) != context.Canceled {
		t.Fatal("canceled")
	}
	r.mu.Lock()
	r.attempt(ctx, c, blockPort, local.Key, fail)
	r.mu.Unlock()
	r.attempt(ctx, nil, blockPort, local.Key, fail)
	r.attempt(ctx, c, chatPort, local.Key, fail)
	r.attempt(ctx, c, blockPort, [32]byte{2}, fail)
	c.role = 36
	r.attempt(ctx, c, blockPort, local.Key, fail)
	c.role = 37
	c.onion[0]++
	r.attempt(ctx, c, blockPort, local.Key, fail)
	c.onion = local.Onion
	if count != 0 {
		t.Fatal("denied operation attempted")
	}
	r.attempt(ctx, c, blockPort, local.Key, fail)
	public := &Circuit{layers: make([]layer, 3), validUntil: time.Now().Add(time.Hour)}
	public.endpoint.IPFSClient = true
	r.attempt(ctx, public, blockPort, local.Key, fail)
	if count != 1 {
		t.Fatal("route changed")
	}
	r.attempt(ctx, c, blockPort, local.Key, fail)
	r.attempt(ctx, c, blockPort, local.Key, fail)
	if count != 2 {
		t.Fatal("retry limit")
	}
}

func TestNET002LocalClient(t *testing.T) {
	p := LocalPeer{Key: [32]byte{1}, PublicTCP: true, IPv4: netip.MustParseAddr("8.8.8.8")}
	c := &Circuit{layers: make([]layer, 3)}
	var count int
	run := func() error {
		count++
		return nil
	}
	for i, port := range []string{chatPort, blockPort} {
		r, err := plan(p, port)
		if err != nil {
			t.Fatal(err)
		}
		attempt := func() error {
			return r.attempt(t.Context(), c, port, p.Key, run)
		}
		c.endpoint.IPFSClient = i == 0
		c.endpoint.ToxClient = i == 1
		c.validUntil = time.Now().Add(time.Hour)
		if attempt() != ErrLink {
			t.Fatal("wrong port hint")
		}
		c.endpoint.IPFSClient = i == 1
		c.endpoint.ToxClient = i == 0
		c.validUntil = time.Now()
		if attempt() != ErrLink {
			t.Fatal("stale path")
		}
		c.validUntil = time.Now().Add(time.Hour)
		c.role = 36
		if attempt() != ErrLink {
			t.Fatal("service route")
		}
		c.role = 0
		if attempt() != nil || attempt() != ErrLink || count != i+1 {
			t.Fatal("reuse")
		}
	}
}
