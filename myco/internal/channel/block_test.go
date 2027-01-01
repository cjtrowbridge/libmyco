// Relay opaque cells between disposable synthetic links. Verify that only
// a complete frame matching the requested CID can reach another store.
package channel

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco"
)

func blockBridge(client, service *terminal, cut bool) error {
	done := make(chan struct{})
	pump := func(a, b *terminal, limit int) {
		defer a.conn.NetConn().Close()
		defer b.conn.NetConn().Close()
		for range limit {
			if moveCell(a, b) != nil {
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

func devices(t *testing.T) (BlockPeer, BlockPeer) {
	a, b := makeKey(t), makeKey(t)
	return BlockPeer{a, pub(b)}, BlockPeer{b, pub(a)}
}

func TestSTO002IsolatedBlock(t *testing.T) {
	ctx := t.Context()
	open := func() *myco.Node {
		n, err := myco.Open(ctx, myco.Config{DataDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			n.Close()
		})
		return n
	}
	source, target := open(), open()
	key := make([]byte, 32)
	rand.Read(key)
	id, err := source.GenerateCredentials(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	p, err := source.Publish(ctx, id, myco.Feed{Title: "Block", Description: strings.Repeat("t", 7000)}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	err = source.AllowSharing(ctx, id, p.Name, p.Sequence)
	if err != nil {
		t.Fatal(err)
	}
	request, err := myco.BlockRequest(p.FeedCID)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"cut", "alter", "block", "withdraw"} {
		kind := "block"
		if mode == "cut" {
			kind = mode
		}
		client, host := meetingPair(t, kind)
		a, b := devices(t)
		if mode == "withdraw" {
			err = source.StopSharing(ctx, id, p.Name)
			if err != nil {
				t.Fatal(err)
			}
		}
		done := make(chan error, 1)
		go func() {
			done <- host.ServeBlock(ctx, b, func(ctx context.Context, req []byte) ([]byte, error) {
				raw, err := source.BlockReply(ctx, p.Name, req)
				if mode == "alter" {
					raw[len(raw)-1] ^= 1
				}
				return raw, err
			})
		}()
		reply, err := client.RequestBlock(ctx, a, request)
		serving := <-done
		if mode == "cut" || mode == "withdraw" {
			if err != ErrLink || serving != ErrLink || reply != nil {
				t.Fatal(mode, serving, err)
			}
		} else {
			if err != nil || serving != nil {
				t.Fatal(mode, serving, err)
			}
			err = target.ImportBlockReply(ctx, p.FeedCID, reply)
			if mode == "alter" && err != myco.ErrBlock || mode == "block" && err != nil {
				t.Fatal(mode, err)
			}
		}
		data, err := target.Block(ctx, p.FeedCID)
		if mode == "alter" || mode == "cut" {
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatal("partial import")
			}
		} else if err != nil || !bytes.Equal(data, p.RSS) {
			t.Fatal("lost block")
		}
		_, err = client.RequestBlock(ctx, a, request)
		if err != ErrLink || host.ServeBlock(ctx, b, nil) != ErrLink {
			t.Fatal("reused")
		}
	}
}

func TestNET002BlockBoundary(t *testing.T) {
	ctx := t.Context()
	_, err := new(Circuit).RequestBlock(ctx, BlockPeer{}, make([]byte, 45))
	if err != ErrLink {
		t.Fatal("unjoined stream")
	}
	for _, mode := range []string{"destination", "disconnect", "short", "wrong"} {
		kind := "reject"
		if mode == "short" || mode == "wrong" {
			kind = "block"
		}
		client, host := meetingPair(t, kind)
		a, b := devices(t)
		done := make(chan error, 1)
		go func() {
			done <- host.ServeBlock(ctx, b, func(context.Context, []byte) ([]byte, error) {
				t.Error("unexpected dispatch")
				return nil, ErrLink
			})
		}()
		if mode == "wrong" {
			a.Expected = pub(makeKey(t))
			_, err = client.RequestBlock(ctx, a, make([]byte, 45))
			if err != ErrLink || <-done != ErrLink {
				t.Fatal("wrong peer")
			}
			continue
		}
		target := blockPort
		if mode == "destination" {
			target = "localhost:4001\x00"
		}
		err = sendRelay(client.link.conn, client.id, client.layers, 1, 1, []byte(target))
		if err != nil {
			t.Fatal(err)
		}
		if mode == "short" {
			_, _, _, err = receiveRelay(client.link.conn, client.id, client.layers)
			if err != nil {
				t.Fatal(err)
			}
			err = sendRelay(client.link.conn, client.id, client.layers, 1, 2, []byte{1, 2, 3, 4, 5})
			if err != nil {
				t.Fatal(err)
			}
		}
		if <-done != ErrLink {
			t.Fatal("unsafe stream")
		}
	}
}

func TestRES001StreamBounds(t *testing.T) {
	for _, bad := range [][]byte{nil, {0}, {128, 0}, {128, 128, 128}, {1}, {255, 255, 127}} {
		_, err := readFrame(bytes.NewReader(bad))
		if err != ErrLink {
			t.Fatal("bad frame")
		}
	}
	s := &shortStream{readCells: 49, writtenCells: 49}
	_, err := s.Read(nil)
	if err != ErrLink {
		t.Fatal("read limit")
	}
	_, err = s.Write([]byte{1})
	if err != ErrLink {
		t.Fatal("write limit")
	}
	_, err = new(Circuit).RequestBlock(t.Context(), BlockPeer{}, nil)
	if err != ErrLink {
		t.Fatal("bad request")
	}
}

// The isolated onion fixtures already pin their period subcredential.
func (c *Circuit) RequestBlock(ctx context.Context, peer BlockPeer, request []byte) ([]byte, error) {
	route, err := plan(LocalPeer{Key: peer.Expected, Onion: c.onion, Pinned: true}, blockPort)
	if err != nil {
		return nil, err
	}
	return route.RequestBlock(ctx, c, peer, request)
}
