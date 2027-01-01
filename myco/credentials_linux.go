// Manage explicit offline publishing identities under the node directory lock.
// The caller owns protection keys. No passphrase handling or protocol startup.
package myco

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
)

// AccountID is the public Ed25519 publishing key, before IPNS encoding.
type AccountID [ed25519.PublicKeySize]byte

var (
	ErrClosed      = errors.New("myco: node closed")
	ErrNoDirectory = errors.New("myco: operation requires a data directory")
	ErrCredentials = errors.New("myco: invalid credential record or protection key")
	ErrLocked      = errors.New("myco: account is locked")
)

const (
	localHeader  = "myco/local/1"
	backupHeader = "myco/export/1"
	// Header, public key, GCM nonce, encrypted seed and authentication tag.
	localSize = len(localHeader) + ed25519.PublicKeySize + 12 + ed25519.SeedSize + 16
)

type signer struct {
	key    ed25519.PrivateKey
	grants map[string]uint64
}

func protection(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 || [32]byte(key) == [32]byte{} {
		return nil, ErrCredentials
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrCredentials
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func seal(header string, id [ed25519.PublicKeySize]byte, private ed25519.PrivateKey, key []byte) ([]byte, error) {
	aead, err := protection(key)
	if err != nil {
		return nil, err
	}
	prefix := append([]byte(header), id[:]...)
	seed := private.Seed()
	defer clear(seed)
	return append(prefix, aead.Seal(nil, nil, seed, prefix)...), nil
}

func unseal(header string, data, key []byte) ([ed25519.PublicKeySize]byte, ed25519.PrivateKey, error) {
	var id [ed25519.PublicKeySize]byte
	aead, err := protection(key)
	offset := len(header) + len(id)
	if err != nil || len(data) != offset+ed25519.SeedSize+aead.Overhead() || string(data[:len(header)]) != header {
		return id, nil, ErrCredentials
	}
	seed, err := aead.Open(nil, nil, data[offset:], data[:offset])
	if err != nil {
		return id, nil, ErrCredentials
	}
	defer clear(seed)
	copy(id[:], data[len(header):offset])
	private := ed25519.NewKeyFromSeed(seed)
	if !private.Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(id[:])) {
		clear(private)
		return [ed25519.PublicKeySize]byte{}, nil, ErrCredentials
	}
	return id, private, nil
}

// All operations hold mu through the last use of the directory or signing key.
func (n *Node) ready() error {
	select {
	case <-n.done:
		return ErrClosed
	default:
	}
	if n.dir == nil {
		return ErrNoDirectory
	}
	return nil
}

func (n *Node) forget(id AccountID) {
	if n.update != nil && n.update.id == id {
		n.update.cancel()
	}
	s := n.active[id]
	if s != nil {
		clear(s.key)
		delete(n.active, id)
	}
}

func (n *Node) activate(id AccountID, private ed25519.PrivateKey) {
	n.forget(id)
	if n.active == nil {
		n.active = make(map[AccountID]*signer)
	}
	n.active[id] = &signer{key: private}
}

// GenerateCredentials creates and unlocks one publishing identity. Supply
// a random 32-byte local key from the host, never raw password or PIN bytes.
func (n *Node) GenerateCredentials(ctx context.Context, local []byte) (AccountID, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return AccountID{}, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return AccountID{}, err
	}
	return n.install(ctx, AccountID(pub), priv, local)
}

// ImportCredentials restores and unlocks one account without replacing any
// existing record. The recovery key opens the bundle, local protects this copy.
func (n *Node) ImportCredentials(ctx context.Context, bundle, recovery, local []byte) (AccountID, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return AccountID{}, err
	}
	id, priv, err := unseal(backupHeader, bundle, recovery)
	if err != nil {
		return AccountID{}, err
	}
	return n.install(ctx, id, priv, local)
}

func (n *Node) check(ctx context.Context) error {
	if ctx == nil {
		return errors.New("myco: missing context")
	}
	err := ctx.Err()
	if err != nil {
		return err
	}
	return n.ready()
}

func (n *Node) install(ctx context.Context, id AccountID, priv ed25519.PrivateKey, local []byte) (AccountID, error) {
	data, err := seal(localHeader, id, priv, local)
	if err == nil {
		err = n.save(ctx, filename(id), data)
	}
	if err != nil {
		clear(priv)
		return AccountID{}, err
	}
	n.activate(id, priv)
	return id, nil
}

// LoadAccount authenticates the stored account even if already unlocked.
// Failure leaves any existing session unchanged.
func (n *Node) LoadAccount(ctx context.Context, id AccountID, local []byte) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return err
	}
	data, err := n.read(filename(id))
	if err != nil {
		return err
	}
	got, priv, err := unseal(localHeader, data, local)
	if err != nil || got != id {
		clear(priv)
		return ErrCredentials
	}
	err = ctx.Err()
	if err != nil {
		clear(priv)
		return err
	}
	n.activate(id, priv)
	return nil
}

// ExportCredentials returns one encrypted portable copy. Use an independent
// random 32-byte recovery key. Anyone with both can publish as this account.
func (n *Node) ExportCredentials(id AccountID, recovery []byte) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.ready()
	if err != nil {
		return nil, err
	}
	s := n.active[id]
	if s == nil {
		return nil, ErrLocked
	}
	return seal(backupHeader, id, s.key, recovery)
}

// LockAccount releases the in-memory signer. Repeated locks are harmless.
func (n *Node) LockAccount(id AccountID) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.ready()
	if err != nil {
		return err
	}
	n.forget(id)
	return nil
}
