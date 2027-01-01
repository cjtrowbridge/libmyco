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
