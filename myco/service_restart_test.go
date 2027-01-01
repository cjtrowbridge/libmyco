// Exercise the actual installation, checkpoint and descriptor scheduler.
// Read revisions from the isolated directories after restarting the node.
package myco

import (
	"bytes"
	"context"
	"encoding/base32"
	"strconv"
	"strings"
	"testing"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

func ackIntroduction(p *torlab.Terminal) error {
	_, err := p.Read(32)
	if err != nil {
		return err
	}
	return p.Send(38, []byte{0})
}

func receiveDescriptor(delivered chan<- []byte, reject bool) func(*torlab.Terminal) error {
	return func(p *torlab.Terminal) error {
		p.Stream = 1
		begin, err := p.Read(13)
		if err != nil || len(begin) != 0 {
			return torlab.ErrLink
		}
		err = p.Send(4, nil)
		if err != nil {
			return err
		}
		const prefix = "POST /tor/hs/3/publish HTTP/1.0\r\nContent-Length: "
		first, err := p.Read(2)
		head, doc, ok := bytes.Cut(first, []byte("\r\n\r\n"))
		if err != nil || !ok || !bytes.HasPrefix(head, []byte(prefix)) {
			return torlab.ErrLink
		}
		size, err := strconv.Atoi(string(head[len(prefix):]))
		if err != nil || size < 1 || size > 20<<10 {
			return torlab.ErrLink
		}
		for len(doc) < size {
			part, err := p.Read(2)
			if err != nil || len(part) == 0 {
				return torlab.ErrLink
			}
			doc = append(doc, part...)
		}
		if len(doc) != size {
			return torlab.ErrLink
		}
		delivered <- doc
		status := "200 OK"
		if reject {
			status = "503 Busy"
		}
		err = p.Send(2, []byte("HTTP/1.0 "+status+"\r\nContent-Length: 0\r\n\r\n"))
		if err != nil {
			return err
		}
		return p.Send(3, []byte{6})
	}
}

func serviceIntroductions(t *testing.T, ctx context.Context, n *Node, lab *torlab.Lab) [2]*torlink.Circuit {
	t.Helper()
	var pair [2]*torlink.Circuit
	for i := range pair {
		guard, err := n.transport.Guard(n.directory)
		requireOK(t, err)
		conn := lab.Stream(t, i+2, ackIntroduction)
		c, err := n.transport.Build(ctx, conn, n.directory, guard, i+2, lab.Docs)
		requireOK(t, err)
		t.Cleanup(func() {
			c.Close()
		})
		_, err = c.Register(ctx)
		requireOK(t, err)
		pair[i] = c
	}
	return pair
}

func TestNET001ServiceRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	lab := torlab.New(t)
	input := TorDirectory{Authorities: []string{lab.Pin}, Certificates: map[string][]byte{lab.Pin: []byte(lab.Cert)}, Consensus: []byte(lab.Consensus)}
	root := t.TempDir()
	key, local := randomKey(), randomKey()
	var identity string
	var previous [2]uint64
	periods, _, err := lab.Snapshot.Periods(time.Now())
	requireOK(t, err)
	for round := range 2 {
		n := testNode(t, root)
		if round == 0 {
			_, err = n.InitializeTorDirectory(ctx, key, input)
			requireOK(t, err)
			identity, err = n.CreateOnionIdentity(ctx, local)
			requireOK(t, err)
		} else {
			_, err = n.RefreshTorDirectory(ctx, key, input)
			requireOK(t, err)
			address, err := n.OnionAddress(ctx, local)
			if err != nil || address != identity {
				t.Fatal("service identity changed", err)
			}
		}
		pub, err := base32.StdEncoding.DecodeString(strings.ToUpper(strings.TrimSuffix(identity, ".onion")))
		requireOK(t, err)
		pair := serviceIntroductions(t, ctx, n, lab)
		_, err = n.preparePublication(ctx, randomKey(), lab.Docs, pair)
		if err != ErrCredentials {
			t.Fatal("wrong credential", err)
		}
		_, err = n.preparePublication(ctx, local, nil, pair)
		if err != torlink.ErrLink {
			t.Fatal("missing descriptors", err)
		}
		priv, burned, err := n.onionState(ctx, local)
		clear(priv)
		requireOK(t, err)
		batch, err := n.preparePublication(ctx, local, lab.Docs, pair)
		requireOK(t, err)
		for i, number := range periods {
			period, err := torlink.Derive([32]byte(pub), number)
			requireOK(t, err)
			_, hop, err := lab.Snapshot.Introduction(time.Now(), lab.Snapshot.Relays[i+2].Identity, lab.Docs)
			requireOK(t, err)
			var first []byte
			seen := map[int]bool{}
			for replica := range 8 {
				index, renew, err := batch.Next()
				if err != nil || !renew.IsZero() || index < 4 || index >= 12 || seen[index] {
					t.Fatal("invalid placement", err)
				}
				seen[index] = true
				guard, err := n.transport.Guard(n.directory)
				requireOK(t, err)
				delivered := make(chan []byte, 1)
				conn := lab.Stream(t, index, receiveDescriptor(delivered, false))
				requireOK(t, batch.Post(ctx, conn, guard, lab.Docs))
				doc := <-delivered
				if replica == 0 {
					first = doc
					_, revision, err := period.ReadDescriptor(doc, &previous[i], hop, time.Now())
					if err != nil || revision <= burned.values[i] || burned.values[i] <= previous[i] {
						t.Fatal("reused revision", err)
					}
					previous[i] = revision
				} else if !bytes.Equal(first, doc) {
					t.Fatal("inconsistent replica bytes")
				}
			}
		}
		_, renew, err := batch.Next()
		if err != nil || renew.IsZero() {
			t.Fatal("missing renewal", err)
		}
		if round == 1 {
			requireOK(t, n.SetSuspended(ctx, true))
		}
		requireOK(t, n.Close())
		_, _, err = batch.Next()
		if err != torlink.ErrLink {
			t.Fatal("retired batch survived")
		}
	}
}
