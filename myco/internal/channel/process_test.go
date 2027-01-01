// Exercise the client against a disposable process with only anonymous pipes.
// Standard output carries test metadata separately from the TLS stream.
package channel

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

type pipeLink struct {
	r, w *os.File
}

func (p pipeLink) Read(b []byte) (int, error) {
	return p.r.Read(b)
}
func (p pipeLink) Write(b []byte) (int, error) {
	return p.w.Write(b)
}
func (p pipeLink) LocalAddr() net.Addr {
	return nil
}
func (p pipeLink) RemoteAddr() net.Addr {
	return nil
}
func (p pipeLink) Close() error {
	return errors.Join(p.r.Close(), p.w.Close())
}
func (p pipeLink) SetReadDeadline(d time.Time) error {
	return p.r.SetReadDeadline(d)
}
func (p pipeLink) SetWriteDeadline(d time.Time) error {
	return p.w.SetWriteDeadline(d)
}
func (p pipeLink) SetDeadline(d time.Time) error {
	return errors.Join(p.SetReadDeadline(d), p.SetWriteDeadline(d))
}

func TestNET001GuardChild(t *testing.T) {
	mode := os.Getenv("LIBMYCO_TEST_GUARD")
	if mode == "" {
		return
	}
	conn := pipeLink{os.NewFile(3, "requests"), os.NewFile(4, "replies")}
	defer conn.Close()
	master := makeKey(t)
	peers, hops := endpoints(t, master)
	meta := json.NewEncoder(os.Stdout)
	err := meta.Encode(hops)
	if err != nil {
		t.Fatal(err)
	}
	if mode == "lost" {
		return
	}
	if mode == "substitution" {
		master = makeKey(t)
	}
	leaf := makeLeaf(t)
	data := greeting(proof(t, master, leaf.Certificate[0]))
	authenticated := false
	err = server(conn, leaf, data, func(c *tls.Conn) error {
		authenticated = true
		return simulate(c, peers, "success", nil, func(c *tls.Conn, id [4]byte, s [3]synthetic) error {
			if mode == "unconfirmed" {
				cookie, err := torlab.NewTerminal(c, id, s).Read(33)
				if err != nil || len(cookie) != 20 {
					return ErrLink
				}
				return meta.Encode(cookie)
			}
			cookie, err := observe(c, id, s, "rend", nil)
			if err != nil {
				return err
			}
			return meta.Encode(cookie)
		})
	})
	if mode == "substitution" {
		if err == nil || authenticated {
			t.Fatal("substituted guard reached circuit")
		}
		return
	}
	if err != nil || !authenticated {
		t.Fatal("guard failed", err)
	}
}

func testPipe(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		r.Close()
		w.Close()
	})
	return r, w
}

func TestNET003GuardProcess(t *testing.T) {
	for _, mode := range []string{"lost", "substitution", "unconfirmed", "confirmed"} {
		t.Run(mode, func(t *testing.T) {
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, exe, "-test.run=^TestNET001GuardChild$")
			child.Env = append(os.Environ(), "LIBMYCO_TEST_GUARD="+mode, "GORACE=atexit_sleep_ms=0")
			requests, w := testPipe(t)
			r, replies := testPipe(t)
			child.ExtraFiles = []*os.File{requests, replies}
			output, err := child.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			child.Stderr = os.Stderr
			err = child.Start()
			if err != nil {
				t.Fatal(err)
			}
			requests.Close()
			replies.Close()
			defer func() {
				err := child.Wait()
				if err != nil || ctx.Err() != nil {
					t.Error("guard termination", err, ctx.Err())
				}
			}()
			link := pipeLink{r, w}
			defer link.Close()
			meta := json.NewDecoder(output)
			var hops [3]directory.Hop
			err = meta.Decode(&hops)
			if err != nil {
				t.Fatal(err)
			}
			circuit, err := Build(ctx, link, signedPath(t, hops))
			if mode == "lost" || mode == "substitution" {
				if err != ErrLink || circuit != nil {
					t.Fatal("unexpected circuit", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer circuit.Close()
			cookie, err := circuit.Reserve(ctx)
			var observed []byte
			readErr := meta.Decode(&observed)
			if readErr != nil || len(observed) != 20 || [20]byte(observed) == [20]byte{} {
				t.Fatal("missing reservation", readErr)
			}
			if mode == "unconfirmed" {
				if err != ErrLink || cookie != [20]byte{} {
					t.Fatal("reservation survived guard loss", err)
				}
			} else if err != nil || cookie != [20]byte(observed) {
				t.Fatal("reservation mismatch", err)
			}
			_, err = circuit.Reserve(ctx)
			if err != ErrLink {
				t.Fatal("circuit reused")
			}
		})
	}
}
