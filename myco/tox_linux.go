// Protect independent Tox identities and a bounded private contact policy.
// No publisher, transport or implicit contact is created by these operations.
package myco

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"strings"
)

var ErrContact = errors.New("myco: invalid or unauthorized contact")

const maxContacts = 256
const chatSize = 36 + maxContacts*33 + grantSize

type chat struct {
	grant         grant
	dht           [32]byte
	sessions      map[[32]byte]*session
	secret, local [32]byte
	nospam        [4]byte
	contacts      map[[32]byte]ContactState
}

func toxAddress(key [32]byte, nospam [4]byte) string {
	var raw [38]byte
	copy(raw[:], key[:])
	copy(raw[32:], nospam[:])
	for i := range 36 {
		raw[36+i%2] ^= raw[i]
	}
	return strings.ToUpper(hex.EncodeToString(raw[:]))
}

func toxKey(address string) ([32]byte, error) {
	if address == "" || !validTox(address) {
		return [32]byte{}, ErrContact
	}
	raw, _ := hex.DecodeString(address[:64])
	key := [32]byte(raw)
	// Accept canonical field encodings only, so aliases cannot evade a block.
	if key[31] >= 128 {
		return [32]byte{}, ErrContact
	}
	high := key[31] == 127 && key[0] >= 237
	for _, v := range key[1:31] {
		high = high && v == 255
	}
	if high {
		return [32]byte{}, ErrContact
	}
	return key, nil
}

func chatFile(key [32]byte) string {
	return "myco-tox-v1-" + hex.EncodeToString(key[:])
}

func (c *chat) seal(id [32]byte) []byte {
	plain := make([]byte, 0, 36+33*len(c.contacts)+grantSize)
	plain = append(plain, c.secret[:]...)
	plain = append(plain, c.nospam[:]...)
	for key, decision := range c.contacts {
		plain = append(plain, key[:]...)
		plain = append(plain, byte(decision))
	}
	plain = c.grant.appendTo(plain)
	defer clear(plain)
	aead, _ := protection(c.local[:])
	return aead.Seal(nil, nil, plain, []byte(chatFile(id)))
}

func (n *Node) dropChat(id [32]byte) {
	c := n.chats[id]
	if c != nil {
		c.grant = grant{}
		clear(c.secret[:])
		clear(c.local[:])
		clear(c.dht[:])
		for key := range c.sessions {
			c.endSession(key)
		}
		clear(c.contacts)
		delete(n.chats, id)
	}
}

func (n *Node) activateChat(id [32]byte, c *chat) {
	n.dropChat(id)
	if n.chats == nil {
		n.chats = make(map[[32]byte]*chat)
	}
	n.chats[id] = c
}

// CreateToxIdentity stores and unlocks a separate messaging identity.
// Retain the returned Tox ID and a private random 32-byte protection key.
func (n *Node) CreateToxIdentity(ctx context.Context, local []byte) (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return "", err
	}
	_, err = protection(local)
	if err != nil {
		return "", err
	}
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	key := [32]byte(private.PublicKey().Bytes())
	c := &chat{secret: [32]byte(private.Bytes()), local: [32]byte(local), contacts: make(map[[32]byte]ContactState)}
	rand.Read(c.nospam[:])
	err = n.save(ctx, chatFile(key), c.seal(key))
	if err != nil {
		clear(c.secret[:])
		clear(c.local[:])
		return "", err
	}
	n.activateChat(key, c)
	return toxAddress(key, c.nospam), nil
}

// LoadToxIdentity authenticates the exact stored ID including nospam.
func (n *Node) LoadToxIdentity(ctx context.Context, address string, local []byte) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return err
	}
	id, err := toxKey(address)
	if err != nil {
		return err
	}
	aead, err := protection(local)
	if err != nil {
		return err
	}
	name := chatFile(id)
	f, err := n.openLocal(name)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > int64(chatSize+aead.Overhead()) {
		return ErrCredentials
	}
	raw, err := io.ReadAll(io.LimitReader(f, info.Size()+1))
	if err != nil || int64(len(raw)) != info.Size() {
		return ErrStorage
	}
	plain, err := aead.Open(nil, nil, raw, []byte(name))
	if err != nil {
		return ErrCredentials
	}
	defer clear(plain)
	if len(plain) < 36 {
		return ErrCredentials
	}
	private, _ := ecdh.X25519().NewPrivateKey(plain[:32])
	nospam := [4]byte(plain[32:])
	if [32]byte(private.PublicKey().Bytes()) != id || toxAddress(id, nospam) != strings.ToUpper(address) {
		return ErrCredentials
	}
	contacts := make(map[[32]byte]ContactState)
	g, entries, err := parseGrant(plain[36:])
	if err != nil {
		return err
	}
	for tail := entries; len(tail) > 0; tail = tail[33:] {
		key := [32]byte(tail)
		state := ContactState(tail[32])
		if contacts[key] != Unknown || key == id || state != Approved && state != Blocked {
			return ErrCredentials
		}
		contacts[key] = state
	}
	if g.until != 0 && contacts[g.peer] != Approved {
		return ErrCredentials
	}
	err = ctx.Err()
	if err != nil {
		return err
	}
	n.activateChat(id, &chat{secret: [32]byte(plain), local: [32]byte(local), nospam: nospam, contacts: contacts, grant: g})
	return nil
}

// LockToxIdentity clears local secret and policy state from the active set.
func (n *Node) LockToxIdentity(address string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	id, err := toxKey(address)
	if err != nil {
		return err
	}
	n.dropChat(id)
	return nil
}
