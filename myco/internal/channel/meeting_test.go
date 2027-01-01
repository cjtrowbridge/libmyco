// Join four independent three-hop test links. Simulated intermediaries pass
// only opaque messages and never receive the end-to-end keys.
package channel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha1"
	"crypto/tls"
	"encoding/binary"
	"hash"
	"io"
	"net"
	"testing"
	"time"
)

type terminal struct {
	conn    *tls.Conn
	id      [4]byte
	hops    [3]synthetic
	in, out hash.Hash
	stream  uint16
}

func (p *terminal) read(cmd byte) ([]byte, error) {
	var cell [514]byte
	_, err := io.ReadFull(p.conn, cell[:])
	if err != nil || [4]byte(cell[:]) != p.id || cell[4] != 3 {
		return nil, ErrLink
	}
	data := cell[5:]
	for _, hop := range p.hops {
		hop.read.XORKeyStream(data, data)
	}
	tag := [4]byte(data[5:9])
	clear(data[5:9])
	p.in.Write(data)
	size := binary.BigEndian.Uint16(data[9:])
	if tag != [4]byte(p.in.Sum(nil)) || size > 498 || data[0] != cmd || binary.BigEndian.Uint16(data[3:]) != p.stream {
		return nil, ErrLink
	}
	return data[11 : 11+size], nil
}

func (p *terminal) send(cmd byte, raw []byte) error {
	cell := [514]byte{4: 3, 5: cmd}
	copy(cell[:4], p.id[:])
	binary.BigEndian.PutUint16(cell[8:], p.stream)
	binary.BigEndian.PutUint16(cell[14:], uint16(len(raw)))
	copy(cell[16:], raw)
	p.out.Write(cell[5:])
	copy(cell[10:14], p.out.Sum(nil))
	for i := 2; i >= 0; i-- {
		p.hops[i].write.XORKeyStream(cell[5:], cell[5:])
	}
	_, err := p.conn.Write(cell[:])
	return err
}

func fixture(t *testing.T, ctx context.Context, last synthetic, act func(*terminal) error) *Circuit {
	t.Helper()
	master := makeKey(t)
	peers, hops := endpoints(t, master)
	peers[2] = last
	hops[2] = last.hop
	leaf := makeLeaf(t)
	hello := greeting(proof(t, master, leaf.Certificate[0]))
	local, remote := net.Pipe()
	done := make(chan error, 1)
	go func() {
		err := server(remote, leaf, hello, func(conn *tls.Conn) error {
			return simulate(conn, peers, "success", nil, func(c *tls.Conn, id [4]byte, s [3]synthetic) error {
				p := terminal{c, id, s, sha1.New(), sha1.New(), 0}
				p.in.Write(s[2].keys[:20])
				p.out.Write(s[2].keys[20:40])
				return act(&p)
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
	if last.hop.IPFSClient || last.hop.ToxClient {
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
	intro.hop.Introduction = true
	rend.hop.Rendezvous = true
	introductions := make(chan []byte, 1)
	meeting := make(chan []byte, 1)
	joined := make(chan *terminal, 1)
	serviceIntro := fixture(t, ctx, intro, func(p *terminal) error {
		_, err := p.read(32)
		if err != nil {
			return err
		}
		err = p.send(38, []byte{0})
		if err != nil {
			return err
		}
		select {
		case data := <-introductions:
			return p.send(35, data)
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
		cookie, err := p.read(33)
		if err != nil {
			return err
		}
		err = p.send(39, nil)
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
			err = p.send(37, data[20:])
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
	descriptor, err := s.Descriptor(identity, store.number, 3, intro.hop, now)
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
		data, err := p.read(34)
		if err != nil {
			return err
		}
		introductions <- data
		return p.send(40, []byte{0, 0, 0})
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
		data, err := p.read(36)
		if err != nil {
			return err
		}
		meeting <- data
		if mode == "stream" || mode == "reject" || mode == "block" || mode == "cut" {
			select {
			case other := <-joined:
				if mode == "reject" {
					defer p.conn.NetConn().Close()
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
	target.hop.Rendezvous = true
	target.hop.Introduction = true
	c.endpoint = target.hop
	s, err := NewService(pub(makeKey(t)), [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := Introduce(s.Offer(), target.hop, [20]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	if c.Join(t.Context(), s, nil) != ErrLink || c.Join(t.Context(), s, raw) != ErrLink {
		t.Fatal("closed rendezvous")
	}
	client := fixture(t, t.Context(), target, func(p *terminal) error {
		_, err := p.read(34)
		if err != nil {
			return err
		}
		return p.send(40, []byte{0, 3, 0})
	})
	if client.Deliver(t.Context(), raw) != ErrLink {
		t.Fatal("negative acknowledgement")
	}
	host := fixture(t, t.Context(), target, func(p *terminal) error {
		_, err := p.read(32)
		if err != nil {
			return err
		}
		err = p.send(38, nil)
		if err != nil {
			return err
		}
		return p.send(35, []byte{0})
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
