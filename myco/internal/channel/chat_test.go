// Check private relay port and short-stream limits.
// All interruptions act on isolated circuits.
package channel

import (
	"bytes"
	"io"
	"testing"
)

func TestNET002ChatStream(t *testing.T) {
	ctx := t.Context()
	var c Circuit
	if c.openPort(true, "example.org:33445\x00") != ErrLink || new(Route).RelayText(ctx, &c, [32]byte{}, nil, nil) != ErrLink || RelayPair(ctx, &c, &c, [32]byte{}, [2][32]byte{}, false) != ErrLink {
		t.Fatal("unsafe target")
	}
	if c.chatStream(ctx, nil) != ErrLink {
		t.Fatal("unjoined")
	}
	c.mu.Lock()
	if c.chatStream(ctx, nil) != ErrLink {
		t.Fatal("busy")
	}
	c.mu.Unlock()
	client, server := meetingPair(t, "reject")
	go func() {
		sendRelay(client.link.conn, client.id, client.layers, 1, 1, []byte("127.0.0.1:33445\x00"))
	}()
	if server.chatStream(ctx, nil) != ErrLink {
		t.Fatal("accepted address")
	}
}

type failedWrite struct {
	io.Reader
	remaining int
}

func (s *failedWrite) Write(raw []byte) (int, error) {
	if s.remaining == 0 {
		return 0, io.ErrClosedPipe
	}
	s.remaining--
	return len(raw), nil
}

func TestNET003ChatFailure(t *testing.T) {
	for i := range 3 {
		r := &failedWrite{bytes.NewReader(make([]byte, 96)), i}
		err := relayFrames(r, make([]byte, 128), false, func([]byte) ([]byte, error) {
			return []byte{1}, nil
		})
		if err != ErrLink {
			t.Fatal("interrupted exchange")
		}
	}
	for _, mode := range []string{"before", "during"} {
		client, server := meetingPair(t, "block")
		if mode == "before" {
			client.link.Close()
		} else {
			server.link.Close()
		}
		if client.openPort(false, chatPort) == nil {
			t.Fatal("lost link")
		}
	}
}
