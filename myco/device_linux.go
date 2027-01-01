// Keep device routing credentials separate from accounts and each other.
// Loading never replaces missing keys or exposes private bytes to the host.
package myco

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
)

const deviceRecord = "myco-ipfs-peer-v1"
// Protected records share one fixed-width header size with localHeader.
const deviceHeader = "myco/peer/v1"

// CreateIPFSIdentity generates the installation Peer ID under a host key.
// No peer, publisher or network activity is started.
func (n *Node) CreateIPFSIdentity(ctx context.Context, local []byte) (string, error) {
	return n.deviceID(ctx, local, true)
}

// IPFSPeerID authenticates an existing installation key.
func (n *Node) IPFSPeerID(ctx context.Context, local []byte) (string, error) {
	return n.deviceID(ctx, local, false)
}

func (n *Node) deviceID(ctx context.Context, local []byte, create bool) (string, error) {
	id, key, err := n.installation(ctx, local, deviceRecord, deviceHeader, create)
	if err != nil {
		return "", err
	}
	clear(key)
	return AccountID(id).Name(), nil
}

func (n *Node) installation(ctx context.Context, local []byte, file, header string, create bool) ([32]byte, ed25519.PrivateKey, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return [32]byte{}, nil, err
	}
	if create {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return [32]byte{}, nil, err
		}
		defer clear(priv)
		id := [32]byte(pub)
		data, err := seal(header, id, priv, local)
		if err != nil {
			return [32]byte{}, nil, err
		}
		err = n.save(ctx, file, data)
		return id, nil, err
	}
	data, err := n.read(file)
	if err != nil {
		return [32]byte{}, nil, err
	}
	err = ctx.Err()
	if err != nil {
		return [32]byte{}, nil, err
	}
	return unseal(header, data, local)
}
