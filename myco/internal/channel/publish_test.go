// Verify two complete upload periods through disposable authenticated links.
// The test terminal observes exact POST bodies, including a failed first try.
package channel

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

type publishFixture struct {
	owner Owner
	epoch *directory.Consensus
	docs  map[[32]byte][]byte
	peers [12]synthetic
	leaf  tls.Certificate
	hello []byte
}

func publicationLab(t *testing.T) *publishFixture {
	t.Helper()
	master := makeKey(t)
	f := &publishFixture{leaf: makeLeaf(t)}
	f.hello = greeting(proof(t, master, f.leaf.Certificate[0]))
	primary, _ := endpoints(t, master)
	f.peers[0], f.peers[1] = primary[0], primary[1]
	var hops [12]directory.Hop
	for i := range hops {
		if i >= 2 {
			peers, _ := endpoints(t, makeKey(t))
			f.peers[i] = peers[2]
			h := &f.peers[i].hop
			h.Identity[0] = byte(i + 1)
			h.HSDir = i >= 4
			// Give every endpoint zero middle weight in the signed fixture.
			h.IPFSClient = true
		}
		hops[i] = f.peers[i].hop
	}
	s, docs := signedSnapshot(t, hops[:])
	f.docs = docs
	f.epoch = f.owner.Install(s, directory.GuardSample{hops[0].Identity})
	t.Cleanup(f.owner.Retire)
	return f
}

func (f *publishFixture) stream(t *testing.T, index int, act func(*terminal) error) net.Conn {
	a, b := net.Pipe()
	peers := [3]synthetic{f.peers[0], f.peers[1], f.peers[index]}
	done := make(chan error, 1)
	go func() {
		err := server(b, f.leaf, f.hello, func(conn *tls.Conn) error {
			return simulate(conn, peers, "success", nil, func(c *tls.Conn, id [4]byte, s [3]synthetic) error {
				p := terminal{c, id, s, sha1.New(), sha1.New(), 0}
				p.in.Write(s[2].keys[:20])
				p.out.Write(s[2].keys[20:40])
				return act(&p)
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

func (f *publishFixture) register(t *testing.T, ctx context.Context, index int) *Circuit {
	t.Helper()
	a := f.stream(t, index, func(p *terminal) error {
		_, err := p.read(32)
		if err != nil {
			return err
		}
		return p.send(38, []byte{0})
	})
	c, err := f.owner.Build(ctx, a, f.epoch, 0, index, f.docs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.Close()
	})
	_, err = c.Register(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func verifyPost(doc []byte, reject bool) func(*terminal) error {
	return func(p *terminal) error {
		err := beginDir(p)
		if err != nil {
			return err
		}
		header := "POST /tor/hs/3/publish HTTP/1.0\r\nContent-Length: " + strconv.Itoa(len(doc)) + "\r\n\r\n"
		want := append([]byte(header), doc...)
		for len(want) > 0 {
			part, err := p.read(2)
			if err != nil || len(part) == 0 || !bytes.HasPrefix(want, part) {
				return ErrLink
			}
			want = want[len(part):]
		}
		if reject {
			err = p.send(2, []byte("HTTP/1.0 503 Busy\r\nContent-Length: 0\r\n\r\n"))
			if err != nil {
				return err
			}
			return p.send(3, []byte{6})
		}
		return respond(p, nil)
	}
}

func TestNET001BothPeriods(t *testing.T) {
	f := publicationLab(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	key := makeKey(t)
	intros := [2]*Circuit{f.register(t, ctx, 2), f.register(t, ctx, 3)}
	batch, err := f.owner.Publication(f.epoch, f.docs, key, [2]uint64{19, 36}, intros)
	if err != nil {
		t.Fatal(err)
	}
	numbers, err := f.owner.UploadPeriods(f.epoch)
	if err != nil {
		t.Fatal(err)
	}
	for i, slot := range batch.periods {
		if slot.targets[0].number != numbers[i] {
			t.Fatal("period changed")
		}
		offer, revision, err := slot.targets[0].period.ReadDescriptor(slot.doc, nil, slot.hop, time.Now())
		if err != nil || revision != uint64(19+i*17) || offer != slot.service.Offer() || offer.Auth != intros[i].registered {
			t.Fatal("unbound offer")
		}
	}
	if batch.periods[0].targets[0].number+1 != batch.periods[1].targets[0].number || bytes.Equal(batch.periods[0].doc, batch.periods[1].doc) {
		t.Fatal("missing overlap")
	}
	var first int
	start := time.Now()
	for i := range 17 {
		index, renew, err := batch.Next()
		if err != nil || index < 4 || !renew.IsZero() {
			t.Fatal("early completion", i)
		}
		if i == 0 {
			first = index
		}
		if i == 16 && (index != first || batch.accepted != 0xfffe) {
			t.Fatal("wrong retry")
		}
		slot := batch.periods[i%16/8]
		conn := f.stream(t, index, verifyPost(slot.doc, i == 0))
		err = batch.Post(ctx, conn, 0, f.docs)
		if (err == nil) != (i != 0) {
			t.Fatal(i, err)
		}
	}
	index, renew, err := batch.Next()
	if err != nil || index != -1 || renew.Before(start.Add(time.Hour)) || renew.After(time.Now().Add(2*time.Hour)) {
		t.Fatal("renewal")
	}
	a, b := net.Pipe()
	defer b.Close()
	if batch.Post(ctx, a, 0, f.docs) != ErrLink {
		t.Fatal("extra upload")
	}
	f.owner.Retire()
	_, err = f.owner.UploadPeriods(f.epoch)
	if err != ErrLink {
		t.Fatal("retired period")
	}
	_, _, err = batch.Next()
	if err != ErrLink {
		t.Fatal("retired publication")
	}
}

func TestNET003PublicationBounds(t *testing.T) {
	f := publicationLab(t)
	key := makeKey(t)
	one, two := f.register(t, t.Context(), 2), f.register(t, t.Context(), 3)
	same := f.register(t, t.Context(), 2)
	for _, pair := range [][2]*Circuit{{one, same}, {one, one}, {one, nil}, {one, new(Circuit)}} {
		_, err := f.owner.Publication(f.epoch, f.docs, key, [2]uint64{1, 2}, pair)
		if err != ErrLink {
			t.Fatal("invalid registration")
		}
	}
	pair := [2]*Circuit{one, two}
	one.mu.Lock()
	_, err := f.owner.Publication(f.epoch, f.docs, key, [2]uint64{1, 2}, pair)
	one.mu.Unlock()
	if err != ErrLink {
		t.Fatal("busy introduction")
	}
	_, err = f.owner.Publication(f.epoch, nil, key, [2]uint64{1, 2}, pair)
	if err != ErrLink {
		t.Fatal("missing directory")
	}
	p, err := f.owner.Publication(f.epoch, f.docs, key, [2]uint64{1, 2}, pair)
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	a, b := net.Pipe()
	defer b.Close()
	if p.Post(cancelled, a, 0, f.docs) != ErrLink || p.cursor != 0 {
		t.Fatal("cancel consumed an attempt")
	}
	p.until = time.Now()
	_, _, err = p.Next()
	if err != ErrLink {
		t.Fatal("expired attempt")
	}
	p.until = time.Now().Add(time.Minute)
	for i := range 32 {
		a, b := net.Pipe()
		b.Close()
		if p.Post(t.Context(), a, 1, f.docs) == nil {
			t.Fatal(i)
		}
	}
	_, _, err = p.Next()
	if err != ErrLink {
		t.Fatal("unbounded retries")
	}
	one.Close()
	_, err = f.owner.Publication(f.epoch, f.docs, key, [2]uint64{1, 2}, pair)
	if err != ErrLink {
		t.Fatal("closed introduction")
	}
	f.owner.Retire()
	_, err = f.owner.Publication(f.epoch, f.docs, key, [2]uint64{3, 4}, pair)
	if err != ErrLink {
		t.Fatal("no snapshot")
	}
}
