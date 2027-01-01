// Shuttle opaque test cells and enforce stream boundaries.
// Incomplete transfers close both anonymous links.
package channel

import (
	"bytes"
	"context"
	"testing"

	"github.com/cjtrowbridge/libmyco/myco/internal/ipfs"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

var blockBridge = torlab.Bridge

func devices(t *testing.T) (BlockPeer, BlockPeer) {
	a, b := makeKey(t), makeKey(t)
	return BlockPeer{a, pub(b)}, BlockPeer{b, pub(a)}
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
	return c.FetchIPFS(ctx, c.onion, peer, ipfs.Bitswap, request)
}

func TestNET002BlockPort(t *testing.T) {
	ctx := t.Context()
	peer, other := devices(t)
	var empty Circuit
	_, err := empty.FetchIPFS(ctx, [32]byte{}, peer, ipfs.Bitswap, make([]byte, 45))
	if err != ErrLink {
		t.Fatal("missing service pin")
	}
	for _, mode := range []string{"disabled", "destination", "stream"} {
		client, host := meetingPair(t, "reject")
		local := Resources{Document: func(context.Context, string) ([]byte, bool) {
			t.Error("block reached document service")
			return nil, false
		}}
		port, id := blockPort, uint16(1)
		if mode != "disabled" {
			local.Peer = other
			local.Native = func(context.Context, []byte) ([]byte, error) {
				t.Error("unauthorized block lookup")
				return nil, ErrLink
			}
			if mode == "destination" {
				port = "127.0.0.1" + blockPort
			} else {
				id = 2
			}
		}
		done := make(chan error, 1)
		go func() {
			done <- host.serve(ctx, local)
		}()
		err := sendRelay(client.link.conn, client.id, client.layers, id, 1, []byte(port))
		if err != nil || <-done != ErrLink {
			t.Fatal(mode, err)
		}
	}
}
