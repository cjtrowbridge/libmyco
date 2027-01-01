// Files move only after explicit approval and never address a local path.
// Assert exact receiver bytes and reservation release under interruption.
package myco

import (
	"bytes"
	"context"
	"encoding/binary"
	"strings"
	"testing"
)

func pass(t *testing.T, from, to *ToxSession, out Outbound) ChatEvent {
	t.Helper()
	e, err := to.Receive(t.Context(), out.Packet)
	requireOK(t, err)
	_, err = from.Receive(t.Context(), e.Reply)
	requireOK(t, err)
	return e
}

func startFile(t *testing.T, x, y *ToxSession, data []byte) FileOffer {
	t.Helper()
	out, err := x.OfferFile(t.Context(), "sample.bin", data)
	requireOK(t, err)
	e := pass(t, x, y, out)
	if e.Offer == nil || e.File != nil || e.Offer.Size != len(data) || y.node.fileBytes != 0 {
		t.Fatal("premature data")
	}
	return *e.Offer
}

func accept(t *testing.T, x, y *ToxSession, f FileOffer) {
	t.Helper()
	out, err := y.AcceptFile(t.Context(), f, f.Size)
	requireOK(t, err)
	if !pass(t, y, x, out).FileAccepted {
		t.Fatal("no acceptance")
	}
}

func TestMSG004PrivateFile(t *testing.T) {
	x, y, _, _ := sessionPair(t)
	ctx := t.Context()
	confirmPair(t, x, y)
	for _, size := range []int{0, 1, fileChunk, fileChunk + 1, MaxPrivateFile} {
		data := bytes.Repeat([]byte{73}, size)
		f := startFile(t, x, y, data)
		_, _, err := x.NextFileChunk(ctx)
		if err != ErrTransfer {
			t.Fatal("early send")
		}
		_, err = y.AcceptFile(ctx, f, size-1)
		if err != ErrBudget {
			t.Fatal("over budget")
		}
		wrong := f
		wrong.Name = "different.bin"
		_, err = y.AcceptFile(ctx, wrong, size)
		if err != ErrTransfer {
			t.Fatal("wrong consent")
		}
		accept(t, x, y, f)
		for {
			out, done, err := x.NextFileChunk(ctx)
			requireOK(t, err)
			e, err := y.Receive(ctx, out.Packet)
			requireOK(t, err)
			if done {
				if e.File == nil || !bytes.Equal(e.File.Data, data) || e.File.FileOffer != f {
					t.Fatal("wrong file")
				}
				retry, err := x.Retry(ctx, out.Sequence)
				requireOK(t, err)
				if pass(t, x, y, retry).File != nil {
					t.Fatal("duplicate file")
				}
				break
			}
			if e.File != nil {
				t.Fatal("partial disclosure")
			}
			_, _, err = x.NextFileChunk(ctx)
			if err != ErrPending {
				t.Fatal("lost pending")
			}
			_, err = x.Receive(ctx, e.Reply)
			requireOK(t, err)
		}
		if x.node.fileBytes != 0 || y.node.fileBytes != 0 {
			t.Fatal("leaked quota")
		}
	}
}

func TestSEC002FileControl(t *testing.T) {
	x, y, a, b := sessionPair(t)
	ctx := t.Context()
	confirmPair(t, x, y)
	for _, bad := range []string{"", "../out", "/absolute", "a\\b", "C:evil", "\x00", "\xff", "a\nb", strings.Repeat("a", 256)} {
		_, err := x.OfferFile(ctx, bad, nil)
		if err != ErrTransfer {
			t.Fatal("unsafe name")
		}
	}
	x.node.fileBytes = fileBudget
	_, err := x.OfferFile(ctx, "a", []byte{1})
	if err != ErrBudget {
		t.Fatal("memory pressure")
	}
	x.node.fileBytes = 0
	data := make([]byte, 2000)
	startFile(t, x, y, data)
	_, err = x.OfferFile(ctx, "other", nil)
	if err != ErrTransfer {
		t.Fatal("silent replacement")
	}
	declined, err := y.CancelFile(ctx)
	requireOK(t, err)
	if !pass(t, y, x, declined).Canceled || x.node.fileBytes != 0 {
		t.Fatal("decline")
	}
	_, err = y.CancelFile(ctx)
	if err != ErrTransfer {
		t.Fatal("absent offer")
	}
	f := startFile(t, x, y, data)
	accept(t, x, y, f)
	out, _, err := x.NextFileChunk(ctx)
	requireOK(t, err)
	pass(t, x, y, out)
	cancel, err := x.CancelFile(ctx)
	requireOK(t, err)
	if !pass(t, x, y, cancel).Canceled || y.node.fileBytes != 0 {
		t.Fatal("partial cancel")
	}
	f = startFile(t, x, y, data)
	accept(t, x, y, f)
	_, _, err = x.NextFileChunk(ctx)
	requireOK(t, err)
	cancel, err = y.CancelFile(ctx)
	requireOK(t, err)
	e, err := x.Receive(ctx, cancel.Packet)
	if err != nil || !e.Canceled || x.node.fileBytes != 0 {
		t.Fatal("crossed cancel")
	}
	_, err = x.Retry(ctx, out.Sequence)
	if err != ErrSession {
		t.Fatal("retry after cancel")
	}
	requireOK(t, x.node.SetContact(ctx, a, b, Blocked))
}

func TestRES002FileCleanup(t *testing.T) {
	x, y, _, _ := sessionPair(t)
	ctx := t.Context()
	confirmPair(t, x, y)
	f := startFile(t, x, y, []byte("data"))
	_, s, err := y.active(ctx)
	requireOK(t, err)
	var event ChatEvent
	for _, bad := range [][]byte{{0x50}, {0x52}, {0x51}, {0x51, 0, f.Number, 3}, {0x51, 0, f.Number, 0}} {
		if s.filePacket(bad, &event) != ErrTransfer {
			t.Fatal("bad control")
		}
	}
	pending, err := y.SendText(ctx, "busy")
	requireOK(t, err)
	_, err = y.AcceptFile(ctx, f, 10)
	if err != ErrPending {
		t.Fatal("pending control")
	}
	pass(t, y, x, pending)
	accept(t, x, y, f)
	if s.filePacket([]byte{0x52, f.Number, 1, 2, 3, 5}, &event) != ErrTransfer || event.File != nil || y.node.fileBytes != 0 {
		t.Fatal("wrong digest")
	}
	oversized := make([]byte, 47)
	oversized[0] = 0x50
	oversized[46] = 'f'
	binary.BigEndian.PutUint64(oversized[6:], MaxPrivateFile+1)
	if s.filePacket(oversized, &event) != ErrBudget {
		t.Fatal("wire size")
	}
	requireOK(t, x.Close())
	requireOK(t, y.Close())
	if x.node.fileBytes != 0 {
		t.Fatal("leak")
	}
	child, cancel := context.WithCancel(ctx)
	cancel()
	_, err = x.OfferFile(child, "a", nil)
	if err != context.Canceled {
		t.Fatal(err)
	}
	_, err = x.AcceptFile(child, f, 100)
	if err != context.Canceled {
		t.Fatal(err)
	}
	_, _, err = x.NextFileChunk(child)
	if err != context.Canceled {
		t.Fatal(err)
	}
	_, err = x.CancelFile(child)
	if err != context.Canceled {
		t.Fatal(err)
	}
	x, y, _, _ = sessionPair(t)
	confirmPair(t, x, y)
	pending, err = x.SendText(ctx, "busy")
	requireOK(t, err)
	_, err = x.OfferFile(ctx, "a", nil)
	if err != ErrPending {
		t.Fatal(err)
	}
	pass(t, x, y, pending)
	_, err = x.OfferFile(ctx, "foo", []byte("private"))
	requireOK(t, err)
	_, err = x.CancelFile(ctx)
	if err != ErrSession || x.node.fileBytes != 0 {
		t.Fatal("in-flight offer canceled")
	}
}
