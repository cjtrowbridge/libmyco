// Run a signed twelve-relay publication experiment with a fixed guard and middle.
// Disposable identities and in-memory links only. Never imported by shipping code.
package torlab

import (
	"bytes"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"hash"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

type Terminal struct {
	Conn    *tls.Conn
	ID      [4]byte
	Hops    [3]Synthetic
	In, Out hash.Hash
	Stream  uint16
}

func (p *Terminal) Read(cmd byte) ([]byte, error) {
	var cell [514]byte
	_, err := io.ReadFull(p.Conn, cell[:])
	if err != nil || [4]byte(cell[:]) != p.ID || cell[4] != 3 {
		return nil, ErrLink
	}
	data := cell[5:]
	for _, hop := range p.Hops {
		if hop.Read != nil {
			hop.Read.XORKeyStream(data, data)
		}
	}
	tag := [4]byte(data[5:9])
	clear(data[5:9])
	p.In.Write(data)
	size := binary.BigEndian.Uint16(data[9:])
	if tag != [4]byte(p.In.Sum(nil)) || size > 498 || data[0] != cmd || binary.BigEndian.Uint16(data[3:]) != p.Stream {
		return nil, ErrLink
	}
	return data[11 : 11+size], nil
}

func (p *Terminal) Send(cmd byte, raw []byte) error {
	cell := [514]byte{4: 3, 5: cmd}
	copy(cell[:4], p.ID[:])
	binary.BigEndian.PutUint16(cell[8:], p.Stream)
	binary.BigEndian.PutUint16(cell[14:], uint16(len(raw)))
	copy(cell[16:], raw)
	p.Out.Write(cell[5:])
	copy(cell[10:14], p.Out.Sum(nil))
	for i := 2; i >= 0; i-- {
		if p.Hops[i].Write != nil {
			p.Hops[i].Write.XORKeyStream(cell[5:], cell[5:])
		}
	}
	_, err := p.Conn.Write(cell[:])
	return err
}

func NewTerminal(c *tls.Conn, id [4]byte, s [3]Synthetic) *Terminal {
	p := &Terminal{c, id, s, sha1.New(), sha1.New(), 0}
	last := 2
	if s[2].Read == nil {
		last = 0
	}
	p.In.Write(s[last].Keys[:20])
	p.Out.Write(s[last].Keys[20:40])
	return p
}

type Lab struct {
	Snapshot                       directory.Snapshot
	Docs                           map[[32]byte][]byte
	Pin, Cert, Consensus, Previous string
	peers                          [12]Synthetic
	leaf                           tls.Certificate
	Hello                          []byte
}

func New(t *testing.T) *Lab {
	t.Helper()
	master := MakeKey(t)
	f := &Lab{leaf: MakeLeaf(t)}
	f.Hello = Greeting(Proof(t, master, f.leaf.Certificate[0]))
	primary, _ := Endpoints(t, master)
	f.peers[0], f.peers[1] = primary[0], primary[1]
	var hops [12]directory.Hop
	for i := range hops {
		if i >= 2 {
			peers, _ := Endpoints(t, MakeKey(t))
			f.peers[i] = peers[2]
			h := &f.peers[i].Hop
			h.Identity[0] = byte(i + 1)
			if i == 5 {
				h.Endpoint = netip.MustParseAddrPort("100.64.0.1:9003")
			}
			if i == 4 {
				h.Endpoint = netip.MustParseAddrPort("198.19.0.1:9003")
			}
			h.HSDir = i >= 4
			if i == 3 {
				h.Endpoint = netip.MustParseAddrPort("198.18.0.1:9003")
			}
			// Give every endpoint zero middle weight in the signed fixture.
			h.IPFSClient = true
		}
		hops[i] = f.peers[i].Hop
	}
	f.Snapshot, f.Docs = SnapshotFixture(t, hops[:], func(_ *testing.T, pin, cert, consensus, previous, _ string) {
		f.Pin = pin
		f.Cert = cert
		f.Consensus = consensus
		f.Previous = previous
	})
	return f
}

func (f *Lab) Stream(t *testing.T, index int, act func(*Terminal) error) net.Conn {
	a, b := net.Pipe()
	peers := [3]Synthetic{f.peers[0], f.peers[1]}
	var candidates []Synthetic
	if index < 0 {
		candidates = f.peers[2:]
	} else {
		peers[2] = f.peers[index]
	}
	done := make(chan error, 1)
	go func() {
		err := Server(b, f.leaf, f.Hello, func(conn *tls.Conn) error {
			if act == nil {
				return simulate(conn, peers, "guard-only", nil, nil, nil)
			}
			mode := "success"
			if index == 0 {
				mode = "directory"
			}
			return simulate(conn, peers, mode, nil, candidates, func(c *tls.Conn, id [4]byte, s [3]Synthetic) error {
				return act(NewTerminal(c, id, s))
			})
		})
		if err != nil {
			b.Close()
		}
		done <- err
	}()
	t.Cleanup(func() {
		b.Close()
		a.Close()
		err := <-done
		if err != nil {
			t.Error("publication terminal", err)
		}
	})
	return a
}

func MoveCell(src, dst *Terminal) error {
	var cell [514]byte
	_, err := io.ReadFull(src.Conn, cell[:])
	if err != nil || cell[4] != 3 || [4]byte(cell[:]) != src.ID {
		return ErrLink
	}
	for _, hop := range src.Hops {
		hop.Read.XORKeyStream(cell[5:], cell[5:])
	}
	copy(cell[:4], dst.ID[:])
	for i := 2; i >= 0; i-- {
		dst.Hops[i].Write.XORKeyStream(cell[5:], cell[5:])
	}
	_, err = dst.Conn.Write(cell[:])
	return err
}

func Bridge(client, service *Terminal, cut bool) error {
	done := make(chan struct{})
	pump := func(a, b *Terminal, limit int) {
		defer a.Conn.NetConn().Close()
		defer b.Conn.NetConn().Close()
		for range limit {
			if MoveCell(a, b) != nil {
				return
			}
		}
	}
	go func() {
		defer close(done)
		pump(client, service, 51)
	}()
	limit := 51
	if cut {
		limit = 12
	}
	pump(service, client, limit)
	<-done
	return nil
}

// Micro verifies the exact requested set before releasing test documents.
func (f *Lab) Micro(indexes []int, mode string) func(*Terminal) error {
	return func(p *Terminal) error {
		p.Stream = 1
		body, err := p.Read(13)
		if err != nil || len(body) != 0 {
			return ErrLink
		}
		err = p.Send(4, nil)
		if err != nil {
			return err
		}
		req := "GET /tor/micro/d/"
		var raw []byte
		for i, index := range indexes {
			if i > 0 {
				req += "-"
			}
			digest := f.Snapshot.Relays[index].Descriptor
			req += base64.RawStdEncoding.EncodeToString(digest[:])
			if i == 0 {
				switch mode {
				case "missing":
					continue
				case "extra":
					raw = append(raw, f.Docs[digest]...)
				case "wrong":
					digest = f.Snapshot.Relays[0].Descriptor
				}
			}
			raw = append(raw, f.Docs[digest]...)
		}
		req += " HTTP/1.0\r\n\r\n"
		for req != "" {
			part, err := p.Read(2)
			if err != nil || len(part) == 0 || !strings.HasPrefix(req, string(part)) {
				return ErrLink
			}
			req = req[len(part):]
		}
		status := "200 OK"
		if mode == "redirect" {
			status = "302 Redirect"
		}
		reply := append([]byte("HTTP/1.0 "+status+"\r\nContent-Length: "+strconv.Itoa(len(raw))+"\r\n\r\n"), raw...)
		// Short fragments exercise stream and circuit acknowledgements.
		for count := 1; len(reply) > 0; count++ {
			n := min(128, len(reply))
			err = p.Send(2, reply[:n])
			if err != nil {
				return err
			}
			reply = reply[n:]
			err = p.CheckCredit(count)
			if err != nil {
				return err
			}
		}
		return p.Send(3, []byte{6})
	}
}

// Seed authenticates with dedicated keys absent from the sample and
// consensus. Only first-hop directory requests run on this fixture.
func Seed(t *testing.T) (*Lab, directory.Hop) {
	t.Helper()
	master := MakeKey(t)
	f := &Lab{leaf: MakeLeaf(t)}
	f.Hello = Greeting(Proof(t, master, f.leaf.Certificate[0]))
	peers, _ := Endpoints(t, master)
	f.peers[0] = peers[0]
	h := &f.peers[0].Hop
	h.Endpoint = netip.MustParseAddrPort("192.0.2.8:9099")
	h.Identity = [20]byte{255}
	return f, *h
}

// CheckCredit verifies the client acknowledged each full receive window.
func (p *Terminal) CheckCredit(count int) error {
	if count%100 == 0 {
		p.Stream = 0
		tag, err := p.Read(5)
		if err != nil || !bytes.Equal(tag, append([]byte{1, 0, 20}, p.Out.Sum(nil)...)) {
			return ErrLink
		}
		p.Stream = 1
	}
	if count%50 == 0 {
		ack, err := p.Read(5)
		if err != nil || len(ack) != 0 {
			return ErrLink
		}
	}
	return nil
}
