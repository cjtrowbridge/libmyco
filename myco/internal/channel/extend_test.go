// Act as three synthetic endpoints of an isolated circuit over one net.Pipe.
// Check both layered requests and send only fixed-format handshake replies.
package channel

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

type synthetic = torlab.Synthetic
type terminal = torlab.Terminal

var (
	makeKey         = torlab.MakeKey
	pub             = torlab.Pub
	signCert        = torlab.SignCert
	extension       = torlab.Extension
	chain           = torlab.Chain
	proof           = torlab.Proof
	variable        = torlab.Variable
	greeting        = torlab.Greeting
	makeLeaf        = torlab.MakeLeaf
	server          = torlab.Server
	endpoints       = torlab.Endpoints
	simulate        = torlab.Simulate
	snapshotFixture = torlab.SnapshotFixture
	hello           = torlab.Hello
)

func TestNET001ThreeHops(t *testing.T) {
	for _, mode := range []string{"success", "padding", "proof", "early", "stall", "first", "key", "link"} {
		t.Run(mode, func(t *testing.T) {
			identity := makeKey(t)
			peers, hops := endpoints(t, identity)
			leaf := makeLeaf(t)
			data := greeting(proof(t, identity, leaf.Certificate[0]))
			client, remote := net.Pipe()
			defer remote.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				err := server(remote, leaf, data, func(conn *tls.Conn) error {
					return simulate(conn, peers, mode, cancel, nil)
				})
				if err != nil {
					remote.Close()
				}
				done <- err
			}()
			if mode == "key" {
				hops[1].Ntor = [32]byte{}
			}
			if mode == "link" {
				hops[0].Ed25519[0] ^= 1
			}
			var circuit *Circuit
			var err error
			if mode == "success" || mode == "early" {
				circuit, err = Build(ctx, client, signedPath(t, hops))
			} else {
				circuit, err = build(ctx, client, hops)
			}
			serverErr := <-done
			if mode == "success" {
				if err != nil || serverErr != nil || len(circuit.layers) != 3 {
					t.Fatal("incomplete circuit", err, serverErr)
				}
				circuit.Close()
			} else if err == nil || circuit != nil {
				t.Fatal("bad circuit accepted")
			}
		})
	}
}

func TestNET003NoPath(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, hops := endpoints(t, makeKey(t))
	empty := Circuit{link: &Link{}}
	if empty.extend(ctx, hops[1]) != ErrLink {
		t.Fatal("accepted canceled extension")
	}
	c, r := net.Pipe()
	defer r.Close()
	_, err := Build(t.Context(), c, directory.Path{})
	if err != ErrLink {
		t.Fatal("missing path accepted")
	}
	_, err = extendCell(c, [4]byte{}, []layer{newLayer(material{})}, directory.Hop{}, &pending{})
	if err != ErrLink {
		t.Fatal("closed connection")
	}
}
