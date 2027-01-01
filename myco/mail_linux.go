// Trial one explicit, expiring delayed message between approved contacts.
// The volunteer holds opaque bytes. Only endpoints know the random grant.
package myco

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"
)

var ErrMail = errors.New("myco: invalid, unavailable or expired mail")

const grantSize = 104
const MailLifetime = 24 * time.Hour

type grant struct {
	peer, key, received [32]byte
	until               int64
}

func (g grant) appendTo(raw []byte) []byte {
	if g.until == 0 {
		return raw
	}
	raw = append(raw, g.peer[:]...)
	raw = append(raw, g.key[:]...)
	raw = append(raw, g.received[:]...)
	return binary.BigEndian.AppendUint64(raw, uint64(g.until))
}

func parseGrant(raw []byte) (grant, []byte, error) {
	if len(raw)%33 == 0 && len(raw) <= 33*maxContacts {
		return grant{}, raw, nil
	}
	i := len(raw) - grantSize
	if i < 0 || i%33 != 0 {
		return grant{}, nil, ErrCredentials
	}
	b := raw[i:]
	g := grant{[32]byte(b), [32]byte(b[32:]), [32]byte(b[64:]), int64(binary.BigEndian.Uint64(b[96:]))}
	if g.key == [32]byte{} || g.until <= 0 {
		return grant{}, nil, ErrCredentials
	}
	return g, raw[:i], nil
}

func (n *Node) saveGrant(ctx context.Context, c *chat, id [32]byte, g grant) error {
	c.grant = g
	err := n.replaceLocal(ctx, chatFile(id), c.seal(id))
	if err != nil {
		n.dropChat(id)
	}
	return err
}

func mailDeadline(now, until time.Time) bool {
	return until.After(now) && !until.After(now.Add(MailLifetime))
}

// GrantMail replaces any preceding grant for this identity. Pass the
// returned secret privately to the named sender only. Zero time revokes.
func (n *Node) GrantMail(ctx context.Context, owner, sender string, until time.Time) ([32]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	c, id, peer, err := n.contact(ctx, owner, sender)
	if err != nil {
		return [32]byte{}, err
	}
	var g grant
	if !until.IsZero() {
		if c.contacts[peer] != Approved || !mailDeadline(time.Now(), until) {
			return [32]byte{}, ErrMail
		}
		g.peer = peer
		g.until = until.UnixNano()
		rand.Read(g.key[:])
	} else if c.grant.peer != peer {
		return [32]byte{}, ErrMail
	}
	err = n.saveGrant(ctx, c, id, g)
	if err != nil {
		return [32]byte{}, err
	}
	return g.key, nil
}

func mailBinding(sender, recipient [32]byte) []byte {
	data := append([]byte("libmyco mail v1\x00"), sender[:]...)
	return append(data, recipient[:]...)
}

// SealMail binds one message to the grant and both endpoint public keys.
// Retain the exact returned packet for retries and receipt verification.
func (n *Node) SealMail(ctx context.Context, owner, recipient string, key [32]byte, text string) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	c, id, peer, err := n.contact(ctx, owner, recipient)
	if err != nil {
		return nil, err
	}
	aead, err := protection(key[:])
	if err != nil || c.contacts[peer] != Approved || len(text) > MaxText || !validMessage([]byte(text)) {
		return nil, ErrMail
	}
	return aead.Seal(nil, nil, []byte(text), mailBinding(id, peer)), nil
}

func mailSize(packet []byte) bool {
	return len(packet) > 28 && len(packet) <= MaxText+28
}

func receiptBinding(hash [32]byte) []byte {
	return append([]byte("libmyco receipt v1\x00"), hash[:]...)
}

// ReceiveMail records acceptance before releasing text. A retry of the same
// packet returns another receipt with empty text, including after restart.
func (n *Node) ReceiveMail(ctx context.Context, owner, sender string, packet []byte) (string, []byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	c, id, peer, err := n.contact(ctx, owner, sender)
	if err != nil {
		return "", nil, err
	}
	g := c.grant
	if c.contacts[peer] != Approved || g.peer != peer || !mailDeadline(time.Now(), time.Unix(0, g.until)) || !mailSize(packet) {
		return "", nil, ErrMail
	}
	aead, _ := protection(g.key[:])
	plain, err := aead.Open(nil, nil, packet, mailBinding(peer, id))
	defer clear(plain)
	if err != nil || !validMessage(plain) {
		return "", nil, ErrMail
	}
	hash := sha256.Sum256(packet)
	var text string
	if g.received == [32]byte{} {
		g.received = hash
		err = n.saveGrant(ctx, c, id, g)
		if err != nil {
			return "", nil, err
		}
		text = string(plain)
	} else if g.received != hash {
		return "", nil, ErrMail
	}
	return text, aead.Seal(nil, nil, nil, receiptBinding(hash)), nil
}

// MailAccepted checks endpoint acceptance of these exact bytes. This is
// neither a read receipt nor transferable proof against a key holder.
func MailAccepted(key [32]byte, packet, receipt []byte) bool {
	aead, err := protection(key[:])
	if err != nil || !mailSize(packet) || len(receipt) != aead.Overhead() {
		return false
	}
	_, err = aead.Open(nil, nil, receipt, receiptBinding(sha256.Sum256(packet)))
	return err == nil
}

type heldMail struct {
	packet []byte
	until  time.Time
}

func (n *Node) mailAvailable(ctx context.Context) error {
	err := n.check(ctx)
	if err != nil {
		return err
	}
	if !time.Now().Before(n.mail.until) {
		n.mail = heldMail{}
	}
	return nil
}

// HoldMail consents to retaining one opaque packet in memory. The host
// must authorize each deposit and pickup. No transport or automatic relay.
func (n *Node) HoldMail(ctx context.Context, packet []byte, until time.Time) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.mailAvailable(ctx)
	if err != nil {
		return err
	}
	if n.suspended {
		return ErrSuspended
	}
	if !mailSize(packet) || !mailDeadline(time.Now(), until) {
		return ErrMail
	}
	if n.mail.packet != nil {
		if bytes.Equal(packet, n.mail.packet) {
			return nil
		}
		return ErrBudget
	}
	n.mail = heldMail{bytes.Clone(packet), until}
	return nil
}

// HeldMail returns a copy or explicitly discards the volunteer's slot.
func (n *Node) HeldMail(ctx context.Context, discard bool) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.mailAvailable(ctx)
	if err != nil {
		return nil, err
	}
	if discard {
		n.mail = heldMail{}
		return nil, nil
	}
	if n.suspended {
		return nil, ErrSuspended
	}
	if n.mail.packet == nil {
		return nil, ErrMail
	}
	return bytes.Clone(n.mail.packet), nil
}
