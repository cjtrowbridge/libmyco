// Exercise signed directory updates through the public library.
// All disposable peers use the same public library as host applications.
package channel_test

import (
	"context"
	"crypto/rand"
	"os"
	"testing"

	"github.com/cjtrowbridge/libmyco/myco"
	"github.com/cjtrowbridge/libmyco/myco/internal/channel"
)

func TestNET001Checkpoint(t *testing.T) {
	channel.CheckpointFixture(t, checkpoint)
}

func checkpoint(t *testing.T, pin, cert, first, second, absent string) {
	ctx := t.Context()
	cfg := myco.Config{DataDir: t.TempDir()}
	n, err := myco.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	local := make([]byte, 32)
	rand.Read(local)
	input := myco.TorDirectory{Authorities: []string{pin}, Certificates: map[string][]byte{pin: []byte(cert)}, Consensus: []byte(absent)}
	_, err = n.InitializeTorDirectory(ctx, local, input)
	if err != myco.ErrDirectory {
		t.Fatal("no eligible guard")
	}
	input.Consensus = []byte(first)
	old, err := n.InitializeTorDirectory(ctx, local, input)
	if err != nil {
		t.Fatal(err)
	}
	_, err = n.InitializeTorDirectory(ctx, local, input)
	if err != os.ErrExist {
		t.Fatal("replaced sample")
	}
	n.Close()
	n, err = myco.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	status, err := n.RefreshTorDirectory(ctx, local, input)
	if err != nil || status != old {
		t.Fatal("reopen failed", err)
	}
	input.Consensus = []byte(second)
	for _, at := range []int{2, 3} {
		child, cancel := context.WithCancel(ctx)
		interrupt := &interruptRefresh{child, cancel, at}
		_, err = n.RefreshTorDirectory(interrupt, local, input)
		cancel()
		if err != context.Canceled {
			t.Fatal("refresh continued after cancellation", err)
		}
		input.Consensus = []byte(first)
		status, err = n.RefreshTorDirectory(ctx, local, input)
		if err != nil || status != old {
			t.Fatal("interruption replaced checkpoint", err)
		}
		input.Consensus = []byte(second)
	}
	updated, err := n.RefreshTorDirectory(ctx, local, input)
	if err != nil || !updated.ValidAfter.After(old.ValidAfter) {
		t.Fatal("update failed", err)
	}
	input.Consensus = []byte(first)
	_, err = n.RefreshTorDirectory(ctx, local, input)
	if err != myco.ErrDirectory {
		t.Fatal("rollback")
	}
	input.Consensus = []byte(second)
	status, err = n.RefreshTorDirectory(ctx, local, input)
	if err != nil || status != updated {
		t.Fatal("lost checkpoint", err)
	}
}

type interruptRefresh struct {
	context.Context
	cancel context.CancelFunc
	left   int
}

func (c *interruptRefresh) Err() error {
	c.left--
	if c.left == 0 {
		c.cancel()
	}
	return c.Context.Err()
}
