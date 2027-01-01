// Interrupt encrypted records only after real test circuit setup.
// Count writes below TLS so the production paths see transport failures.
package channel

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
)

type faultConn struct {
	net.Conn
	writes atomic.Int32
	cut    atomic.Int32
	hit    atomic.Bool
}

func (f *faultConn) Write(buf []byte) (int, error) {
	if f.writes.Add(1) == f.cut.Load() {
		f.hit.Store(true)
		return 0, io.ErrClosedPipe
	}
	return f.Conn.Write(buf)
}

func arm(c *Circuit, nth int32) *faultConn {
	f := c.link.conn.NetConn().(*faultConn)
	f.writes.Store(0)
	f.cut.Store(nth)
	return f
}

func TestNET003FeedWrites(t *testing.T) {
	ctx := t.Context()
	for _, phase := range []string{"begin", "connected", "get"} {
		client, host := meetingPair(t, "block")
		target := client
		nth := int32(1)
		if phase == "connected" {
			target = host
		}
		if phase == "get" {
			nth = 2
		}
		f := arm(target, nth)
		done := make(chan error, 1)
		go func() {
			done <- host.ServeFeed(ctx, func(context.Context, string) ([]byte, bool) {
				t.Error("premature lookup")
				return nil, false
			})
		}()
		data, err := client.PeerFeed(ctx, client.onion)
		served := <-done
		if err == nil || served == nil || data != nil || !f.hit.Load() {
			t.Fatal(phase, err, served)
		}
	}
}

func TestNET003DirectoryWrites(t *testing.T) {
	f := publicationLab(t)
	ctx := t.Context()
	for _, ack := range []bool{false, true} {
		raw := &faultConn{Conn: f.Stream(t, -1, nil)}
		c, err := f.owner.Prepare(ctx, raw, f.epoch, 0, f.docs)
		if err != nil {
			t.Fatal(err)
		}
		raw.cut.Store(raw.writes.Load() + 1)
		var data []byte
		if ack {
			err = c.acknowledge(100)
		} else {
			data, err = c.document(ctx, false)
		}
		c.Close()
		if err == nil || data != nil || !raw.hit.Load() {
			t.Fatal("guard write", ack, err)
		}
	}
}

func TestNET003BlockWrites(t *testing.T) {
	// Measure through the first lookup so changes in TLS fragmentation
	// across supported toolchains do not hardcode a handshake length.
	ctx := t.Context()
	var nth int32
	for _, interrupt := range []bool{false, true} {
		client, host := meetingPair(t, "block")
		a, b := devices(t)
		f := arm(client, nth)
		done := make(chan error, 1)
		go func() {
			done <- host.ServeBlock(ctx, b, func(context.Context, []byte) ([]byte, error) {
				if interrupt {
					t.Error("incomplete block dispatched")
				}
				nth = f.writes.Load()
				return []byte{1, 1}, nil
			})
		}()
		request := make([]byte, 45)
		request[0] = 44
		data, err := client.RequestBlock(ctx, a, request)
		served := <-done
		if interrupt {
			if err == nil || served == nil || data != nil || !f.hit.Load() {
				t.Fatal("block request", err, served)
			}
		} else if err != nil || served != nil || nth < 2 || len(data) != 2 {
			t.Fatal("calibration", err, served, nth)
		}
	}
}
