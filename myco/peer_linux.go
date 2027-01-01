// Bind a protected installation key to an expected IPFS device identity.
// No peer identity lookup or key generation is implicit.
package myco

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/cjtrowbridge/libmyco/myco/internal/ipfs"
)

// peerTLS consumes a dedicated isolated stream. Both ends pin each other.
// Callers close the underlying transport directly when done.
func (n *Node) peerTLS(ctx context.Context, conn net.Conn, local []byte, expected string, server bool) (*tls.Conn, error) {
	key, err := nameKey(expected)
	if err != nil || key == (AccountID{}) {
		conn.Close()
		return nil, ipfs.ErrPeer
	}
	_, host, err := n.installation(ctx, local, deviceRecord, deviceHeader, false)
	if err != nil {
		conn.Close()
		return nil, err
	}
	defer clear(host)
	return ipfs.Authenticate(ctx, conn, host, key, server)
}
