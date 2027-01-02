// Join four independent three-hop test links. Simulated intermediaries pass
// only opaque messages and never receive the end-to-end keys.
package channel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

func fixture(t *testing.T, ctx context.Context, last synthetic, act func(*terminal) error) *Circuit {
	t.Helper()
	master := makeKey(t)
	peers, hops := endpoints(t, master)
	peers[2] = last
	hops[2] = last.Hop
	leaf := makeLeaf(t)
	hello := greeting(proof(t, master, leaf.Certificate[0]))
	pipe, remote := net.Pipe()
	local := &faultConn{Conn: pipe}
	done := make(chan error, 1)
	go func() {
		err := server(remote, leaf, hello, func(conn *tls.Conn) error {
			return simulate(conn, peers, "success", nil, func(c *tls.Conn, id [4]byte, s [3]synthetic) error {
				return act(torlab.NewTerminal(c, id, s))
			})
		})
		if err != nil {
			remote.Close()
		}
		done <- err
	}()
	t.Cleanup(func() {
		remote.Close()
		local.Close()
		err := <-done
		if err != nil {
			t.Error("terminal", err)
		}
	})
	var circuit *Circuit
	var err error
	if last.Hop.IPFSClient || last.Hop.ToxClient {
		circuit, err = Build(ctx, local, signedPath(t, hops))
	} else {
		circuit, err = build(ctx, local, hops)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		circuit.Close()
	})
	return circuit
}

func meetingPair(t *testing.T, mode string) (*Circuit, *Circuit) {
	t.Helper()
	return meetingAt(t, mode, makeKey(t))
}

func meetingAt(t *testing.T, mode string, identity ed25519.PrivateKey) (*Circuit, *Circuit) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	a, _ := endpoints(t, makeKey(t))
	b, _ := endpoints(t, makeKey(t))
	intro, rend := a[2], b[2]
	intro.Hop.Introduction = true
	rend.Hop.Rendezvous = true
	introductions := make(chan []byte, 1)
	meeting := make(chan []byte, 1)
	joined := make(chan *terminal, 1)
	serviceIntro := fixture(t, ctx, intro, func(p *terminal) error {
		_, err := p.Read(32)
		if err != nil {
			return err
		}
		err = p.Send(38, []byte{0})
		if err != nil {
			return err
		}
		select {
		case data := <-introductions:
			return p.Send(35, data)
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	auth, err := serviceIntro.Register(ctx)
	if err != nil {
		t.Fatal(err)
	}
	store, fetch, dir, snapshot, docs := replicas(t, pub(identity), intro)
	period := store.period
	s, err := NewService(auth, period.Subcredential)
	if err != nil {
		t.Fatal(err)
	}
	client := fixture(t, ctx, rend, func(p *terminal) error {
		cookie, err := p.Read(33)
		if err != nil {
			return err
		}
		err = p.Send(39, nil)
		if err != nil {
			return err
		}
		select {
		case data := <-meeting:
			if !bytes.Equal(cookie, data[:20]) {
				return ErrLink
			}
			if mode == "tamper" {
				data[83] ^= 1
			}
			if mode == "padded" || mode == "tamper" {
				data = append(data, bytes.Repeat([]byte{1}, 84)...)
			}
			err = p.Send(37, data[20:])
			if (mode == "stream" || mode == "reject" || mode == "block" || mode == "cut") && err == nil {
				joined <- p
			}
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	cookie, err := client.Reserve(ctx)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	descriptor, err := s.Descriptor(identity, store.number, 3, intro.Hop, now)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := transfer(t, ctx, descriptor, store, fetch, dir, intro, snapshot, docs)
	if err != nil {
		t.Fatal(err)
	}
	m, raw, err := client.Request(offer)
	if err != nil || bytes.Contains(raw, cookie[:]) {
		t.Fatal("exposed cookie", err)
	}
	clientIntro := fixture(t, ctx, intro, func(p *terminal) error {
		data, err := p.Read(34)
		if err != nil {
			return err
		}
		introductions <- data
		return p.Send(40, []byte{0, 0, 0})
	})
	err = clientIntro.Deliver(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	delivered, err := serviceIntro.Receive(ctx)
	if err != nil || !bytes.Equal(raw, delivered) {
		t.Fatal("introduction changed")
	}
	host := fixture(t, ctx, rend, func(p *terminal) error {
		data, err := p.Read(36)
		if err != nil {
			return err
		}
		meeting <- data
		if mode == "stream" || mode == "reject" || mode == "block" || mode == "cut" {
			select {
			case other := <-joined:
				if mode == "reject" {
					defer p.Conn.NetConn().Close()
					return moveCell(other, p)
				}
				if mode == "block" || mode == "cut" {
					return blockBridge(other, p, mode == "cut")
				}
				return bridge(other, p)
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})
	err = host.Join(ctx, s, delivered)
	if err != nil {
		t.Fatal(err)
	}
	err = client.Await(ctx, m)
	if mode == "tamper" {
		if err != ErrLink || len(client.layers) != 3 {
			t.Fatal("tampered handshake accepted")
		}
	} else if err != nil || len(client.layers) != 4 || len(host.layers) != 4 {
		t.Fatal("missing virtual hop", err)
	}
	return client, host
}

func TestNET001MeetingPair(t *testing.T) {
	meetingPair(t, "tamper")
	meetingPair(t, "padded")
	client, host := meetingPair(t, "success")
	a, b := client.layers[3], host.layers[3]
	for _, pair := range [][2]layer{{a, b}, {b, a}} {
		plain := []byte("isolated data")
		encrypted := bytes.Clone(plain)
		pair[0].forward.XORKeyStream(encrypted, encrypted)
		if bytes.Equal(plain, encrypted) {
			t.Fatal("plaintext")
		}
		pair[1].backward.XORKeyStream(encrypted, encrypted)
		if !bytes.Equal(plain, encrypted) || !bytes.Equal(pair[0].sent.Sum(nil), pair[1].received.Sum(nil)) {
			t.Fatal("mismatched virtual layers")
		}
	}
}

func TestSEC002InvalidRoles(t *testing.T) {
	c := &Circuit{}
	ctx := t.Context()
	if c.Deliver(ctx, nil) != ErrLink || c.Join(ctx, nil, nil) != ErrLink || c.Await(ctx, nil) != ErrLink {
		t.Fatal("invalid circuit role")
	}
	_, err := c.Receive(ctx)
	if err != ErrLink {
		t.Fatal(err)
	}
	_, _, err = c.Request(Offer{})
	if err != ErrLink {
		t.Fatal(err)
	}
}

func TestNET003MeetingInterruptions(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	n, r := net.Pipe()
	r.Close()
	c := &Circuit{link: &Link{conn: tls.Client(n, &tls.Config{})}, layers: make([]layer, 3), intro: true, rend: true}
	if c.Join(ctx, nil, nil) != context.Canceled || c.Deliver(ctx, make([]byte, 490)) != context.Canceled {
		t.Fatal("canceled role")
	}
	c.role = 32
	_, err := c.Receive(ctx)
	if err != context.Canceled {
		t.Fatal(err)
	}
	c.role = 37
	if c.Await(ctx, &Meeting{circuit: c}) != context.Canceled {
		t.Fatal("canceled wait")
	}
	c.role = 0
	peers, _ := endpoints(t, makeKey(t))
	target := peers[2]
	target.Hop.Rendezvous = true
	target.Hop.Introduction = true
	c.endpoint = target.Hop
	s, err := NewService(pub(makeKey(t)), [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := Introduce(s.Offer(), target.Hop, [20]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	if c.Join(t.Context(), s, nil) != ErrLink || c.Join(t.Context(), s, raw) != ErrLink {
		t.Fatal("closed rendezvous")
	}
	client := fixture(t, t.Context(), target, func(p *terminal) error {
		_, err := p.Read(34)
		if err != nil {
			return err
		}
		return p.Send(40, []byte{0, 3, 0})
	})
	if client.Deliver(t.Context(), raw) != ErrLink {
		t.Fatal("negative acknowledgement")
	}
	host := fixture(t, t.Context(), target, func(p *terminal) error {
		_, err := p.Read(32)
		if err != nil {
			return err
		}
		err = p.Send(38, nil)
		if err != nil {
			return err
		}
		return p.Send(35, []byte{0})
	})
	_, err = host.Register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_, err = host.Receive(t.Context())
	if err != ErrLink {
		t.Fatal("short introduction")
	}
}
