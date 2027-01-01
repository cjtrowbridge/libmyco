// Verify two complete upload periods through disposable authenticated links.
// The test terminal observes exact POST bodies, including a failed first try.
package channel

import (
	"bytes"
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

type publishFixture struct {
	owner Owner
	epoch *directory.Consensus
	docs  map[[32]byte][]byte
	*torlab.Lab
}

func publicationLab(t *testing.T) *publishFixture {
	l := torlab.New(t)
	f := &publishFixture{Lab: l, docs: l.Docs}
	f.epoch = f.owner.Install(l.Snapshot, directory.GuardSample{l.Snapshot.Relays[0].Identity})
	t.Cleanup(f.owner.Retire)
	return f
}

func (f *publishFixture) register(t *testing.T, ctx context.Context, index int) *Circuit {
	t.Helper()
	a := f.Stream(t, index, func(p *terminal) error {
		_, err := p.Read(32)
		if err != nil {
			return err
		}
		return p.Send(38, []byte{0})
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
			part, err := p.Read(2)
			if err != nil || len(part) == 0 || !bytes.HasPrefix(want, part) {
				return ErrLink
			}
			want = want[len(part):]
		}
		if reject {
			err = p.Send(2, []byte("HTTP/1.0 503 Busy\r\nContent-Length: 0\r\n\r\n"))
			if err != nil {
				return err
			}
			return p.Send(3, []byte{6})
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
		conn := f.Stream(t, index, verifyPost(slot.doc, i == 0))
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
