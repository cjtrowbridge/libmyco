// The worker must release the signing slot on every startup failure.
// Stall the key source before the first stream and race local retirement.
package myco

import (
	"context"
	"net"
	"testing"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

func renewalNode(t *testing.T) (*Node, *torlab.Lab, []byte) {
	t.Helper()
	lab := torlab.New(t)
	n := testNode(t, t.TempDir())
	key := randomKey()
	_, err := n.CreateOnionIdentity(t.Context(), key)
	requireOK(t, err)
	input := TorDirectory{Authorities: []string{lab.Pin}, Certificates: map[string][]byte{lab.Pin: []byte(lab.Cert)}, Consensus: []byte(lab.Consensus)}
	_, err = n.InitializeTorDirectory(t.Context(), randomKey(), input)
	requireOK(t, err)
	return n, lab, key
}

func TestNET003ServiceKey(t *testing.T) {
	ctx := t.Context()
	n, lab, key := renewalNode(t)
	calls := 0
	pause := func(context.Context, int) (net.Conn, error) {
		calls++
		return nil, torlink.ErrLink
	}
	if n.runService(ctx, nil, lab.Docs, pause) != ErrDirectory {
		t.Fatal("nil source")
	}
	var copyKey []byte
	unlock := func(context.Context) ([]byte, error) {
		copyKey = append([]byte(nil), key...)
		return copyKey, nil
	}
	err := n.runService(ctx, unlock, lab.Docs, pause)
	if err != torlink.ErrLink || calls != 1 || [32]byte(copyKey) != [32]byte{} {
		t.Fatal("startup", err)
	}
	ready := make(chan struct{})
	waiting := func(ctx context.Context) ([]byte, error) {
		close(ready)
		<-ctx.Done()
		return key, ctx.Err()
	}
	done := make(chan error, 1)
	go func() {
		done <- n.runService(ctx, waiting, lab.Docs, pause)
	}()
	<-ready
	if n.runService(ctx, unlock, lab.Docs, pause) != ErrDirectory {
		t.Fatal("concurrent start")
	}
	requireOK(t, n.SetSuspended(ctx, true))
	if <-done != context.Canceled || n.serviceCancel != nil || calls != 1 || [32]byte(key) != [32]byte{} {
		t.Fatal("canceled key")
	}
	if n.runService(ctx, unlock, lab.Docs, pause) != ErrSuspended {
		t.Fatal("suspended start")
	}
}

func TestNET003ServiceEpoch(t *testing.T) {
	n, lab, _ := renewalNode(t)
	ctx, err := n.beginService(t.Context())
	requireOK(t, err)
	defer n.endService()
	install := func(next *torlab.Lab) {
		sample, err := next.Snapshot.InitialGuards(time.Now())
		requireOK(t, err)
		n.mu.Lock()
		defer n.mu.Unlock()
		n.acceptEpoch(next.Snapshot, sample)
	}
	install(lab)
	requireOK(t, ctx.Err())
	install(torlab.New(t))
	if ctx.Err() != context.Canceled {
		t.Fatal("continued on changed directory")
	}
}
