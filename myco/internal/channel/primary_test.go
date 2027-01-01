// Check primary guard cooldown across signed relay changes.
// All circuit attempts use anonymous in-memory pipes.
package channel

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

func TestNET001PrimarySchedule(t *testing.T) {
	start := time.Now()
	var r guardRetry
	for _, tc := range []struct {
		hours int
		delay time.Duration
	}{
		{0, 10 * time.Minute}, {5, 10 * time.Minute}, {6, 90 * time.Minute}, {95, 90 * time.Minute}, {96, 4 * time.Hour}, {167, 4 * time.Hour}, {168, 9 * time.Hour},
	} {
		now := start.Add(time.Duration(tc.hours) * time.Hour)
		r.failed(now)
		if r.since != start || r.next != now.Add(tc.delay) {
			t.Fatal(tc)
		}
	}
}

func TestNET001PrimaryRetry(t *testing.T) {
	identity := makeKey(t)
	peers, hops := endpoints(t, identity)
	s, docs := signedSnapshot(t, hops[:])
	sample := directory.GuardSample{hops[0].Identity, hops[1].Identity, hops[2].Identity, {4}}
	p := NewPrimaries(sample)
	sample[0] = sample[3]
	var raw [3][]byte
	for i, r := range s.Relays {
		raw[i] = docs[r.Descriptor]
	}
	expect := func(now time.Time, want int) {
		t.Helper()
		i, err := p.Next(s, now)
		if i != want || (err == nil) != (want >= 0) {
			t.Fatal(i, err, want)
		}
	}
	expect(s.ValidUntil, -1)
	expect(time.Now(), 0)
	indices := [3]int{0, 1, 2}
	reject := func(ctx context.Context, path [3]int) {
		t.Helper()
		local, remote := net.Pipe()
		remote.Close()
		c, err := p.Build(ctx, local, s, path, raw)
		if c != nil || err == nil {
			t.Fatal("bad circuit")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	reject(ctx, indices)
	reject(t.Context(), [3]int{1, 0, 2})
	reject(t.Context(), [3]int{0, 0, 2})
	expect(time.Now(), 0)
	reject(t.Context(), indices)
	expect(time.Now(), 1)
	s.Relays[1], s.Relays[0] = s.Relays[0], s.Relays[1]
	expect(time.Now(), 0)
	s.Relays[1], s.Relays[0] = s.Relays[0], s.Relays[1]
	p.retry[1].failed(time.Now())
	expect(time.Now(), 2)
	p.retry[2].failed(time.Now())
	expect(time.Now(), -1)
	expect(p.retry[0].next.Add(-time.Nanosecond), -1)
	expect(p.retry[0].next, 0)
	for _, mode := range []string{"early", "success"} {
		p.retry[0].next = time.Now()
		local, remote := net.Pipe()
		leaf := makeLeaf(t)
		data := greeting(proof(t, identity, leaf.Certificate[0]))
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		done := make(chan error, 1)
		go func() {
			done <- server(remote, leaf, data, func(conn *tls.Conn) error {
				return simulate(conn, peers, mode, cancel, nil)
			})
		}()
		c, err := p.Build(ctx, local, s, indices, raw)
		serverErr := <-done
		remote.Close()
		cancel()
		if c != nil {
			c.Close()
		}
		if (mode == "success") != (err == nil) || mode == "success" && serverErr != nil || p.retry[0] != (guardRetry{}) {
			t.Fatal(mode, err, serverErr)
		}
		expect(time.Now(), 0)
	}
}
