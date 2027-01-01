// Keep direct session packets separate from the one-shot TCP relay.
// Reject stale routes, unauthorized content and unearned acknowledgments.
package myco

import (
	"github.com/cjtrowbridge/libmyco/myco/internal/tox"
	"testing"
)

func TestMSG002RelayBinding(t *testing.T) {
	ctx := t.Context()
	x, y, a, b := sessionPair(t)
	pin := public([32]byte{3})
	_, err := x.RelayStep(ctx, nil)
	if err != ErrSession {
		t.Fatal(err)
	}
	for _, key := range [][32]byte{{}, x.peer, x.owner} {
		_, err = x.StartRelay(ctx, key, "text")
		if err != ErrSession {
			t.Fatal(err)
		}
	}
	_, err = y.StartRelay(ctx, pin, "unauthorized")
	if err != ErrSession {
		t.Fatal(err)
	}
	_, err = x.StartRelay(ctx, pin, "text")
	requireOK(t, err)
	_, err = x.Handshake(ctx, nil)
	if err != ErrSession {
		t.Fatal("mixed session")
	}
	_, err = x.RelayStep(ctx, nil)
	if err != ErrSession {
		t.Fatal(err)
	}
	_, err = x.RelayStep(ctx, nil)
	if err != ErrSession {
		t.Fatal(err)
	}
	_, err = x.StartRelay(ctx, pin, "again")
	if err != ErrSession {
		t.Fatal(err)
	}
	_, err = y.StartRelay(ctx, pin, "")
	requireOK(t, err)
	requireOK(t, y.node.SetContact(ctx, b, a, Blocked))
	_, err = y.RelayStep(ctx, nil)
	if err != ErrContact {
		t.Fatal(err)
	}
}

func TestMSG002InnerFailure(t *testing.T) {
	x, y, _, _ := sessionPair(t)
	c := x.node.chats[x.owner]
	s := c.sessions[x.peer]
	r := &routeState{client: &tox.Client{}, step: 4}
	s.relay = r
	_, err := s.relayPayload(c, []byte{3})
	if err != ErrSession {
		t.Fatal(err)
	}
	s.relay = nil
	confirmPair(t, x, y)
	other := y.node.chats[y.owner].sessions[y.peer]
	s.relay = r
	r.step = 6
	_, err = s.relayPayload(c, nil)
	if err != ErrMessage {
		t.Fatal(err)
	}
	_, err = s.relayPayload(c, other.encrypt([]byte{0x40, 'a'}, 0))
	if err != ErrSession {
		t.Fatal("premature content")
	}
	r.step = 7
	_, err = s.relayPayload(c, other.encrypt([]byte{1}, 1))
	if err != ErrSession {
		t.Fatal("missing text")
	}
	r.text = "hello"
	_, err = s.relayPayload(c, other.encrypt([]byte{1}, 1))
	if err != ErrSession {
		t.Fatal("false receipt")
	}
}

func TestMSG004RelayBounds(t *testing.T) {
	ctx := t.Context()
	x, y, _, _ := sessionPair(t)
	defer x.Close()
	defer y.Close()
	pin := public([32]byte{4})
	for _, f := range []relayFile{
		{label: "../escape"}, {label: "one", data: make([]byte, fileChunk+1)},
		{label: VoiceName, data: []byte{1}}, {label: "one", declined: true},
		{expected: FileOffer{Name: "two", Size: fileChunk + 1}},
	} {
		for _, h := range []*ToxSession{x, y} {
			_, err := h.startRelay(ctx, pin, "", &f)
			if err != ErrTransfer {
				t.Fatal("invalid file mode")
			}
		}
	}
	s := session{relay: &routeState{step: 6, file: new(relayFile)}}
	reject := func() {
		t.Helper()
		e, err := s.fileStep(ChatEvent{})
		if err == nil || e.Done || e.Packet != nil {
			t.Fatal("unearned receipt")
		}
	}
	reject()
	s.relay.step = 7
	reject()
	s.relay.file.label = "one"
	reject()
	s.acked = 1
	reject()
	s.relay.step = 8
	reject()
	s.relay.file.label = ""
	reject()
}

func TestMSG004RelayInterrupted(t *testing.T) {
	x, y, _, _ := sessionPair(t)
	confirmPair(t, x, y)
	c := x.node.chats[x.owner]
	s := c.sessions[x.peer]
	other := y.node.chats[y.owner].sessions[y.peer]
	s.relay = &routeState{client: new(tox.Client), step: 6, file: &relayFile{label: "test", data: []byte{1}}}
	_, err := s.relayPayload(c, other.encrypt([]byte{1}, 0))
	requireOK(t, err)
	if x.node.fileBytes != 1 {
		t.Fatal("missing sender reserve")
	}
	s.relay.step = 7
	// A cancel without an acknowledgment retires the session during dispatch.
	_, err = s.relayPayload(c, other.encrypt([]byte{0x51, 1, 0, 2}, 0))
	if err != ErrSession || x.node.fileBytes != 0 || len(c.sessions) != 0 {
		t.Fatal("canceled session survived")
	}
}
