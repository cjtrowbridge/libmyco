// Verify one-use grant persistence and exposure only after a durable write.
// Simulate wrong recipients, stale approvals and a full or expired volunteer.
package myco

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func TestMSG006Mail(t *testing.T) {
	ctx := t.Context()
	x, y, a, b := sessionPair(t)
	n, m := x.node, y.node
	until := time.Now().Add(time.Hour)
	for _, when := range []time.Time{{}, time.Now(), until.Add(MailLifetime)} {
		_, err := m.GrantMail(ctx, b, a, when)
		if err != ErrMail {
			t.Fatal(err)
		}
	}
	_, err := m.GrantMail(ctx, a, b, until)
	if err != ErrLocked {
		t.Fatal(err)
	}
	k, err := m.GrantMail(ctx, b, a, until)
	requireOK(t, err)
	_, err = n.SealMail(ctx, b, a, k, "wrong")
	if err != ErrLocked {
		t.Fatal(err)
	}
	_, err = n.SealMail(ctx, a, b, k, "")
	if err != ErrMail {
		t.Fatal(err)
	}
	packet, err := n.SealMail(ctx, a, b, k, strings.Repeat("a", MaxText))
	requireOK(t, err)
	altered := bytes.Clone(packet)
	altered[2] ^= 1
	_, _, err = m.ReceiveMail(ctx, a, b, packet)
	if err != ErrLocked {
		t.Fatal(err)
	}
	_, _, err = m.ReceiveMail(ctx, b, a, altered)
	if err != ErrMail {
		t.Fatal(err)
	}
	text, receipt, err := m.ReceiveMail(ctx, b, a, packet)
	requireOK(t, err)
	if len(text) != MaxText || !MailAccepted(k, packet, receipt) || MailAccepted(k, altered, receipt) || MailAccepted(k, packet, nil) {
		t.Fatal("receipt")
	}
	second, err := n.SealMail(ctx, a, b, k, "another")
	requireOK(t, err)
	_, _, err = m.ReceiveMail(ctx, b, a, second)
	if err != ErrMail {
		t.Fatal("grant reused")
	}
	text, receipt, err = m.ReceiveMail(ctx, b, a, packet)
	requireOK(t, err)
	if text != "" || !MailAccepted(k, packet, receipt) {
		t.Fatal("duplicate")
	}
	_, err = m.GrantMail(ctx, b, a, time.Time{})
	requireOK(t, err)
	_, _, err = m.ReceiveMail(ctx, b, a, packet)
	if err != ErrMail {
		t.Fatal("revoked")
	}
	_, err = m.GrantMail(ctx, b, a, until)
	requireOK(t, err)
	requireOK(t, m.SetContact(ctx, b, a, Blocked))
	if m.chats[y.owner].grant.until != 0 {
		t.Fatal("grant survived block")
	}
	_, err = m.GrantMail(ctx, b, a, until)
	if err != ErrMail {
		t.Fatal("blocked sender")
	}
}

func TestMSG006Expiry(t *testing.T) {
	ctx := t.Context()
	x, y, a, b := sessionPair(t)
	until := time.Now().Add(time.Hour)
	k, err := y.node.GrantMail(ctx, b, a, until)
	requireOK(t, err)
	p, err := x.node.SealMail(ctx, a, b, k, "sample")
	requireOK(t, err)
	c := y.node.chats[y.owner]
	c.grant.until = time.Now().UnixNano()
	_, _, err = y.node.ReceiveMail(ctx, b, a, p)
	if err != ErrMail {
		t.Fatal(err)
	}
	c.grant.until = until.UnixNano()
	interrupted, cancel := context.WithCancel(ctx)
	defer cancel()
	text, r, err := y.node.ReceiveMail(cancelAfterCheck{interrupted, cancel}, b, a, p)
	if err == nil || text != "" || r != nil || y.node.chats[y.owner] != nil {
		t.Fatal("interrupted receipt")
	}
	interrupted, cancel = context.WithCancel(ctx)
	defer cancel()
	k, err = x.node.GrantMail(cancelAfterCheck{interrupted, cancel}, a, b, until)
	if err == nil || k != [32]byte{} {
		t.Fatal("interrupted grant")
	}
}

func TestMSG006Keeper(t *testing.T) {
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	until := time.Now().Add(time.Hour)
	p := make([]byte, 1400)
	if n.HoldMail(ctx, p, time.Now()) != ErrMail || n.HoldMail(ctx, append(p, 0), until) != ErrMail {
		t.Fatal("size or expiry")
	}
	requireOK(t, n.HoldMail(ctx, p, until))
	requireOK(t, n.HoldMail(ctx, p, until.Add(time.Hour)))
	p[0]++
	if n.HoldMail(ctx, p, until) != ErrBudget || n.mail.until != until {
		t.Fatal("overwritten")
	}
	q, err := n.HeldMail(ctx, false)
	requireOK(t, err)
	q[1]++
	if n.mail.packet[1] != 0 {
		t.Fatal("retained alias")
	}
	n.mail.until = time.Now()
	_, err = n.HeldMail(ctx, false)
	if err != ErrMail || n.mail.packet != nil {
		t.Fatal("expired")
	}
	requireOK(t, n.HoldMail(ctx, p, until))
	_, err = n.HeldMail(ctx, true)
	requireOK(t, err)
	requireOK(t, n.Close())
	if n.HoldMail(ctx, p, until) != ErrClosed {
		t.Fatal("closed")
	}
	_, err = n.HeldMail(ctx, false)
	if err != ErrClosed {
		t.Fatal(err)
	}
}

func TestMSG006Record(t *testing.T) {
	for _, raw := range [][]byte{{1}, make([]byte, grantSize), make([]byte, grantSize+1), make([]byte, 257*33)} {
		_, _, err := parseGrant(raw)
		if err != ErrCredentials {
			t.Fatal(err)
		}
	}
	x, _, a, _ := sessionPair(t)
	c := x.node.chats[x.owner]
	c.grant = grant{peer: x.peer, until: 1}
	requireOK(t, x.node.replaceLocal(t.Context(), chatFile(x.owner), c.seal(x.owner)))
	if x.node.LoadToxIdentity(t.Context(), a, c.local[:]) != ErrCredentials {
		t.Fatal("empty grant key")
	}
	c.grant = grant{peer: x.owner, key: x.peer, until: 1}
	requireOK(t, x.node.replaceLocal(t.Context(), chatFile(x.owner), c.seal(x.owner)))
	if x.node.LoadToxIdentity(t.Context(), a, c.local[:]) != ErrCredentials {
		t.Fatal("unapproved grant")
	}
}
