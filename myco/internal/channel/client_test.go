// Simulate third-party Tor replies inside a terminal fixture only.
// Never open an actual connection or act on a received address.
package channel

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco"
	"github.com/cjtrowbridge/libmyco/myco/internal/ipfs"
	"github.com/cjtrowbridge/libmyco/myco/internal/tox"
)

type fixtureTCP struct {
	net.Conn
	p    *terminal
	tail []byte
}

func (s *fixtureTCP) Read(dst []byte) (int, error) {
	if len(s.tail) == 0 {
		raw, err := s.p.read(2)
		if err != nil {
			return 0, err
		}
		s.tail = raw
	}
	n := copy(dst, s.tail)
	s.tail = s.tail[n:]
	return n, nil
}

func (s *fixtureTCP) Write(raw []byte) (int, error) {
	size := len(raw)
	for len(raw) > 0 {
		n := min(len(raw), 498)
		err := s.p.send(2, raw[:n])
		if err != nil {
			return 0, err
		}
		raw = raw[n:]
	}
	return size, nil
}

func remoteCircuit(t *testing.T, ctx context.Context, want, mode string, work func(net.Conn) error) *Circuit {
	peers, _ := endpoints(t, makeKey(t))
	last := peers[2]
	last.hop.IPFSClient = true
	last.hop.ToxClient = true
	return fixture(t, ctx, last, func(p *terminal) error {
		defer p.conn.NetConn().Close()
		if want == "8.8.8.8:4001\x00" {
			p.stream = 3
			name, err := p.read(11)
			if err != nil || string(name) != "peer.example.org\x00" {
				return ErrLink
			}
			answer := []byte{4, 4, 8, 8, 8, 8, 0, 0, 0, 60}
			if mode == "dns" {
				answer[2] = 127
			}
			err = p.send(12, answer)
			if err != nil {
				return err
			}
			if mode == "dns" {
				p.stream = 1
				_, err = p.read(1)
				if err == nil {
					return ErrLink
				}
				return nil
			}
		}
		p.stream = 1
		raw, err := p.read(1)
		if err != nil || string(raw) != want {
			return ErrLink
		}
		reply := []byte{8, 8, 8, 8, 0, 0, 0, 60}
		switch mode {
		case "drop":
			return nil
		case "denied":
			return p.send(3, []byte{4})
		case "substitution":
			reply[0] = 9
		case "empty":
			reply = nil
		}
		err = p.send(4, reply)
		if err != nil || mode != "valid" {
			return err
		}
		return work(&fixtureTCP{Conn: p.conn.NetConn(), p: p})
	})
}

func TestNET001RemoteBlock(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	source, err := myco.Open(ctx, myco.Config{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	id, err := source.GenerateCredentials(ctx, randBytes())
	if err != nil {
		t.Fatal(err)
	}
	pub, err := source.Publish(ctx, id, myco.Feed{Title: "Test", Description: "Pinned"}, time.Now().Add(time.Hour))
	if err != nil || source.AllowSharing(ctx, id, pub.Name, pub.Sequence) != nil {
		t.Fatal("publication", err)
	}
	req, err := myco.BlockRequest(pub.FeedCID)
	if err != nil {
		t.Fatal(err)
	}
	want, err := source.BlockReply(ctx, pub.Name, req)
	if err != nil {
		t.Fatal(err)
	}
	client, server := devices(t)
	policy := LocalPeer{Key: client.Expected, IPv4: netip.MustParseAddr("8.8.8.8"), PublicTCP: true, Hostname: "peer.example.org"}
	route, err := plan(policy, blockPort)
	if err != nil {
		t.Fatal(err)
	}
	const target = "8.8.8.8:4001\x00"
	c := remoteCircuit(t, ctx, target, "denied", nil)
	c.validUntil = time.Now().Add(10 * time.Second)
	_, err = route.RequestBlock(ctx, c, client, req)
	if err != ErrLink {
		t.Fatal("denied port")
	}
	c = remoteCircuit(t, ctx, target, "valid", func(raw net.Conn) error {
		conn, err := ipfs.Negotiate(ctx, raw, server.Host, server.Expected, true, ipfs.Bitswap)
		if err != nil {
			return err
		}
		var packet [45]byte
		_, err = io.ReadFull(conn, packet[:])
		if err != nil || !bytes.Equal(packet[:], req) {
			return ErrLink
		}
		_, err = conn.Write(want)
		return err
	})
	response, err := route.RequestBlock(ctx, c, client, req)
	if err != nil || !bytes.Equal(response, want) {
		t.Fatal("failed retry", err)
	}
	stored, err := source.Resolve(ctx, pub.Name)
	if err != nil || stored.Root != pub.Root {
		t.Fatal("local content lost")
	}
	for _, mode := range []string{"empty", "substitution", "dns", "drop"} {
		route, _ = plan(policy, blockPort)
		c = remoteCircuit(t, ctx, target, mode, nil)
		_, err = route.RequestBlock(ctx, c, client, req)
		if err != ErrLink {
			t.Fatal(mode)
		}
	}
}

func TestNET001RemoteChat(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	sessions, peers := chatContacts(t, false)
	secret, _ := ecdh.X25519().GenerateKey(rand.Reader)
	key := [32]byte(secret.PublicKey().Bytes())
	var addresses [2]chan io.ReadWriter
	var circuits [2]*Circuit
	release := make(chan struct{})
	defer close(release)
	for i := range 2 {
		addresses[i] = make(chan io.ReadWriter, 1)
		circuits[i] = remoteCircuit(t, ctx, "8.8.8.8:33445\x00", "valid", func(conn net.Conn) error {
			addresses[i] <- conn
			<-release
			return nil
		})
	}
	done := make(chan error, 2)
	for i, h := range sessions {
		go func() {
			r, _ := plan(LocalPeer{Key: key, PublicTCP: true, IPv4: netip.MustParseAddr("8.8.8.8")}, chatPort)
			first, err := h.StartRelay(ctx, key, []string{"private", ""}[i])
			var last myco.RelayEvent
			if err == nil {
				err = r.RelayText(ctx, circuits[i], key, first, func(raw []byte) ([]byte, error) {
					e, err := h.RelayStep(ctx, raw)
					last = e
					return e.Packet, err
				})
			}
			if !last.Done || last.Text != []string{"", "private"}[i] {
				err = ErrLink
			}
			done <- err
		}()
	}
	var pair [2]io.ReadWriter
	for i := range 2 {
		select {
		case pair[i] = <-addresses[i]:
		case <-ctx.Done():
			t.Fatal("missing BEGIN")
		}
	}
	err := tox.Pair(pair, [32]byte(secret.Bytes()), peers)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		err = <-done
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestNET003RemoteClosed(t *testing.T) {
	var noPath Circuit
	if noPath.ServeBlock(t.Context(), BlockPeer{}, func(context.Context, []byte) ([]byte, error) {
		panic("unjoined service")
	}) != ErrLink {
		t.Fatal("wrong role")
	}
	c, host := meetingPair(t, "block")
	host.link.Close()
	c.link.Close()
	local := LocalPeer{Key: [32]byte{1}, PublicTCP: true, IPv4: netip.MustParseAddr("8.8.8.8")}
	for _, name := range []string{"", "peer.example.org"} {
		local.Hostname = name
		r, _ := plan(local, blockPort)
		if r.openRemote(c) != ErrLink || r.client(t.Context(), nil, blockPort, local.Key, nil) != ErrLink {
			t.Fatal("closed")
		}
	}
	_, err := new(Route).RequestBlock(t.Context(), c, BlockPeer{}, nil)
	if err != ErrLink {
		t.Fatal("invalid request")
	}
}
