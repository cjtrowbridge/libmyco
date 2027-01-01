// Simulate third-party Tor replies inside a terminal fixture only.
// Never open an actual connection or act on a received address.
package channel

import (
	"context"
	"net"
	"net/netip"
	"testing"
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
