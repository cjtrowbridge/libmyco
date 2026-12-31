// Keep the installation's v3 onion service identity separate from publishers.
// These offline operations never start Tor, open sockets or forward traffic.
package myco

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base32"
	"strings"
)

const (
	onionRecord = "myco-onion-v3"
	onionHeader = "myco/onion/1"
)

// Encode the Tor rendezvous specification's ONIONADDRESS format.
func onionAddress(public [ed25519.PublicKeySize]byte) string {
	const version = 3
	input := append([]byte(".onion checksum"), public[:]...)
	digest := sha3.Sum256(append(input, version))
	address := append(public[:], digest[:2]...)
	address = append(address, version)
	return strings.ToLower(base32.StdEncoding.EncodeToString(address)) + ".onion"
}

// CreateOnionIdentity generates one installation key under local protection.
// Supply a random 32-byte key. A second creation fails with os.ErrExist.
// The returned address identifies a key only. No service is listening.
func (n *Node) CreateOnionIdentity(ctx context.Context, local []byte) (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return "", err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	defer clear(priv)
	id := [ed25519.PublicKeySize]byte(pub)
	data, err := seal(onionHeader, id, priv, local)
	if err != nil {
		return "", err
	}
	err = n.save(ctx, onionRecord, data)
	if err != nil {
		return "", err
	}
	return onionAddress(id), nil
}

// OnionAddress authenticates the installation record and returns its v3 name.
// Compare it with any previously trusted address before use. Missing or
// unreadable credentials never trigger generation or network access.
func (n *Node) OnionAddress(ctx context.Context, local []byte) (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return "", err
	}
	data, err := n.read(onionRecord)
	if err != nil {
		return "", err
	}
	id, priv, err := unseal(onionHeader, data, local)
	if err != nil {
		return "", err
	}
	defer clear(priv)
	err = ctx.Err()
	if err != nil {
		return "", err
	}
	return onionAddress(id), nil
}
