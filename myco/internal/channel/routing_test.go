// Reject unsupported Kademlia requests and invalid circuit roles.
// Never dispatch a malformed packet to the service.
package channel

import (
	"context"
	"testing"

	"github.com/cjtrowbridge/libmyco/myco/internal/ipfs"
)

func TestNET002QueryShape(t *testing.T) {
	for _, raw := range [][]byte{nil, make([]byte, 49), make([]byte, 39), []byte("CONNECT example.org:80")} {
		_, err := new(Route).Query(t.Context(), nil, BlockPeer{}, raw)
		if err != ErrLink {
			t.Fatal("invalid query")
		}
	}
}

func TestNET002RoutingDenied(t *testing.T) {
	ctx := t.Context()
	a, b := devices(t)
	for _, raw := range [][]byte{{255}, {38, 8, 2}, {1, 0}} {
		client, host := meetingPair(t, "block")
		done := make(chan error, 1)
		go func() {
			done <- host.ServeQuery(ctx, b, func(context.Context, []byte) ([]byte, error) {
				t.Error("invalid query dispatched")
				return nil, ErrLink
			})
		}()
		r, _ := plan(LocalPeer{Onion: client.onion, Key: a.Expected}, blockPort)
		err := r.client(ctx, client, blockPort, a.Expected, func(s *shortStream) error {
			conn, err := ipfs.Negotiate(ctx, s, a.Host, a.Expected, false, ipfs.Kademlia)
			if err != nil {
				return err
			}
			_, err = conn.Write(raw)
			return err
		})
		if err != nil || <-done != ErrLink {
			t.Fatal(err)
		}
	}
}
