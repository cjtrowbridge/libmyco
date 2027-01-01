// Exchange authenticated encrypted data between two separately stored clients.
// Compare PyNaCl output and exercise contact loss, replay and receipt ordering.
package myco

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func confirmPair(t *testing.T, x, y *ToxSession) {
	ctx := t.Context()
	exchange(t, x, y)
	for _, pair := range [][2]*ToxSession{{x, y}, {y, x}} {
		msg, err := pair[0].Confirm(ctx)
		requireOK(t, err)
		_, err = pair[1].Receive(ctx, msg)
		requireOK(t, err)
	}
}

func TestINT002Data(t *testing.T) {
	var s session
	for i := range s.shared {
		s.shared[i] = byte(i)
	}
	copy(s.send[:], s.shared[:])
	raw := s.encrypt([]byte("@message"), 0)
	if hex.EncodeToString(raw) != "1b1617b51b834efa1cd5b1b3a5fa93dabbaa245eff384fc7caa210fb51ea4d1bee2df2" {
		t.Fatal("wire mismatch")
	}
	n := [24]byte{22: 255, 23: 255}
	if packetNonce(n, 257) != ([24]byte{21: 1, 22: 1}) {
		t.Fatal("nonce carry")
	}
}

func TestMSG002Delivery(t *testing.T) {
	x, y, a, b := sessionPair(t)
	ctx := t.Context()
	_, err := x.Confirm(ctx)
	if err != ErrSession {
		t.Fatal("premature")
	}
	confirmPair(t, x, y)
	text := strings.Repeat("x", MaxText)
	out, err := x.SendText(ctx, text)
	if err != nil || len(out.Packet) != 1400 || bytes.Contains(out.Packet, []byte(text)) {
		t.Fatal("encrypted data", err)
	}
	for _, bad := range []string{"", "\x00", "\xff", text + "a"} {
		_, err = x.SendText(ctx, bad)
		if err != ErrMessage {
			t.Fatal("invalid text")
		}
	}
	_, err = x.SendText(ctx, "busy")
	if err != ErrPending {
		t.Fatal("unbounded queue")
	}
	for _, i := range []int{0, 1, 2, 3, 1380} {
		bad := bytes.Clone(out.Packet)
		bad[i] ^= 1
		_, err = y.Receive(ctx, bad)
		if err != ErrMessage {
			t.Fatal("altered message")
		}
	}
	_, err = x.Receive(ctx, out.Packet)
	if err != ErrMessage {
		t.Fatal("reflection")
	}
	first, err := y.Receive(ctx, out.Packet)
	if err != nil || first.Text != text {
		t.Fatal("not delivered", err)
	}
	_, err = y.Receive(ctx, out.Packet)
	if err != ErrMessage {
		t.Fatal("duplicate packet")
	}
	status, err := x.Delivery(ctx, out.Sequence)
	if err != nil || status != Accepted {
		t.Fatal("premature receipt")
	}
	retry, err := x.Retry(ctx, out.Sequence)
	if err != nil || bytes.Equal(retry.Packet, out.Packet) {
		t.Fatal("nonce reuse")
	}
	again, err := y.Receive(ctx, retry.Packet)
	if err != nil || again.Text != "" || len(again.Reply) == 0 {
		t.Fatal("duplicate message")
	}
	_, err = x.Receive(ctx, again.Reply)
	requireOK(t, err)
	status, err = x.Delivery(ctx, out.Sequence)
	if err != nil || status != Acknowledged {
		t.Fatal("missing receipt")
	}
	_, err = x.Receive(ctx, first.Reply)
	requireOK(t, err)
	_, err = x.Retry(ctx, out.Sequence)
	if err != ErrMessage {
		t.Fatal("retry after receipt")
	}
	_, err = x.Delivery(ctx, 42)
	if err != ErrMessage {
		t.Fatal("phantom packet")
	}
	requireOK(t, x.node.SetContact(ctx, a, b, Blocked))
	_, err = x.SendText(ctx, "no")
	if err != ErrContact {
		t.Fatal("blocked send")
	}
	_, err = x.Retry(ctx, 0)
	if err != ErrContact {
		t.Fatal("blocked retry")
	}
	status, err = x.Delivery(ctx, 0)
	if err != ErrContact || status != Failed {
		t.Fatal("retired status")
	}
	_, err = x.Receive(ctx, again.Reply)
	if err != ErrContact {
		t.Fatal("blocked receipt")
	}
}

func TestSEC002Ordered(t *testing.T) {
	x, y, _, _ := sessionPair(t)
	ctx := t.Context()
	exchange(t, x, y)
	_, err := x.SendText(ctx, "before confirmation")
	if err != ErrSession {
		t.Fatal(err)
	}
	_, s, err := x.active(ctx)
	requireOK(t, err)
	for _, data := range [][]byte{{1, 2}, {0}, {0x40, 1}} {
		_, err = y.Receive(ctx, s.encrypt(data, 0))
		if err != ErrMessage {
			t.Fatal("unconfirmed or malformed")
		}
	}
	for _, pair := range [][2]*ToxSession{{x, y}, {y, x}} {
		p, err := pair[0].Confirm(ctx)
		requireOK(t, err)
		_, err = pair[1].Receive(ctx, p)
		requireOK(t, err)
	}
	for _, data := range [][]byte{{0x40, 0}, {0x33, 2}, {0x18, 1}, {0x45}} {
		_, err = y.Receive(ctx, s.encrypt(data, 0))
		if err != ErrMessage {
			t.Fatal("invalid message")
		}
	}
	_, err = y.Receive(ctx, s.encrypt([]byte("@gap"), 1))
	if err != ErrMessage {
		t.Fatal("delivery gap")
	}
	s.nonces = nonceLimit
	_, err = x.Confirm(ctx)
	if err != ErrSession {
		t.Fatal("exhaustion")
	}
}

func TestMSG003Indicators(t *testing.T) {
	x, y, _, _ := sessionPair(t)
	ctx := t.Context()
	confirmPair(t, x, y)
	_, err := x.SendOnline(ctx, true)
	if err != ErrContact {
		t.Fatal("implicit presence")
	}
	requireOK(t, x.AllowIndicators(ctx, true))
	send := func(out Outbound, err error) {
		t.Helper()
		requireOK(t, err)
		e, err := y.Receive(ctx, out.Packet)
		requireOK(t, err)
		_, err = x.Receive(ctx, e.Reply)
		requireOK(t, err)
	}
	check := func(want Presence) {
		got, err := y.Presence(ctx)
		if err != nil || got != want {
			t.Fatal("wrong presence", err)
		}
	}
	send(x.SendTyping(ctx, true))
	check(Presence{})
	requireOK(t, y.AllowIndicators(ctx, true))
	send(x.SendOnline(ctx, true))
	send(x.SendTyping(ctx, true))
	check(Presence{true, true})
	_, s, err := y.active(ctx)
	requireOK(t, err)
	s.typing = time.Now().Add(-time.Second)
	check(Presence{true, false})
	send(x.SendTyping(ctx, false))
	send(x.SendOnline(ctx, false))
	check(Presence{})
	send(x.SendOnline(ctx, true))
	requireOK(t, y.AllowIndicators(ctx, false))
	check(Presence{})
	_, err = x.SendTyping(ctx, true)
	requireOK(t, err)
	requireOK(t, x.AllowIndicators(ctx, false))
	_, err = x.Presence(ctx)
	if err != ErrSession || x.AllowIndicators(ctx, true) != ErrSession {
		t.Fatal("pending signal retained")
	}
	_, err = x.SendTyping(ctx, true)
	if err != ErrSession {
		t.Fatal(err)
	}
}
