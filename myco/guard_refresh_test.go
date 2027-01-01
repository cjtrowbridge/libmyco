// Observe a signed directory update on the actual private guard path.
// Fragment the reply to verify stream and circuit acknowledgments.
package myco

import (
	"bytes"
	"context"
	"net"
	"strconv"
	"testing"

	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

func sendConsensus(body string, interrupt func() error) func(*torlab.Terminal) error {
	return sendDirectoryBody("/tor/status-vote/current/consensus-microdesc", body, interrupt)
}

func sendDirectoryBody(target, body string, interrupt func() error) func(*torlab.Terminal) error {
	return func(p *torlab.Terminal) error {
		p.Stream = 1
		data, err := p.Read(13)
		if err != nil || len(data) != 0 {
			return torlab.ErrLink
		}
		err = p.Send(4, nil)
		if err != nil {
			return err
		}
		req, err := p.Read(2)
		if err != nil || string(req) != "GET "+target+" HTTP/1.0\r\n\r\n" {
			return torlab.ErrLink
		}
		raw := []byte("HTTP/1.0 200 OK\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body)
		count := 0
		for len(raw) > 0 {
			part := min(max(8, len(body)/250), len(raw))
			err = p.Send(2, raw[:part])
			if err != nil {
				return err
			}
			raw = raw[part:]
			count++
			if count%100 == 0 {
				p.Stream = 0
				ack, err := p.Read(5)
				if err != nil || !bytes.Equal(ack, append([]byte{1, 0, 20}, p.Out.Sum(nil)...)) {
					return torlab.ErrLink
				}
				p.Stream = 1
			}
			if count == 100 && interrupt != nil {
				return interrupt()
			}
			if count%50 == 0 {
				ack, err := p.Read(5)
				if err != nil || len(ack) != 0 {
					return torlab.ErrLink
				}
			}
		}
		if count < 200 && target != "/tor/keys/all" {
			return torlab.ErrLink
		}
		return p.Send(3, []byte{6})
	}
}

func TestNET001GuardRefresh(t *testing.T) {
	ctx := t.Context()
	lab := torlab.New(t)
	key := randomKey()
	root := t.TempDir()
	n := testNode(t, root)
	trust := TorDirectory{Authorities: []string{lab.Pin}, Certificates: map[string][]byte{lab.Pin: []byte(lab.Cert)}, Consensus: []byte(lab.Previous)}
	start, err := n.InitializeTorDirectory(ctx, key, trust)
	requireOK(t, err)
	old := n.directory
	_, err = n.refreshFromGuard(ctx, randomKey(), trust, lab.Docs, nil)
	if err == nil {
		t.Fatal("wrong checkpoint key")
	}
	_, err = n.refreshFromGuard(ctx, key, trust, nil, nil)
	if err == nil {
		t.Fatal("missing guard")
	}
	poll := func(body string) (DirectoryStatus, error) {
		return n.refreshFromGuard(ctx, key, trust, lab.Docs, func(_ context.Context, index int) (net.Conn, error) {
			if index != 0 {
				t.Fatal("wrong primary")
			}
			return lab.Stream(t, 0, sendConsensus(body, nil)), nil
		})
	}
	same, err := poll(lab.Previous)
	if err != nil || same != start || n.directory != old || len(lab.Previous) <= 20<<10 {
		t.Fatal("large consensus", err)
	}
	_, err = poll("x" + lab.Consensus[1:])
	if err != ErrDirectory || n.directory != old {
		t.Fatal("invalid replacement", err)
	}
	current, err := poll(lab.Consensus)
	requireOK(t, err)
	if !current.ValidAfter.After(start.ValidAfter) || n.directory == old || n.directory.Digest != lab.Snapshot.Digest {
		t.Fatal("missing authenticated update")
	}
	_, err = n.acceptDirectory(ctx, key, trust, false, old)
	if err != ErrDirectory {
		t.Fatal("late work")
	}
	_, err = poll(lab.Previous)
	if err != ErrDirectory || n.directory.Digest != lab.Snapshot.Digest {
		t.Fatal("rollback")
	}
	_, err = n.refreshFromGuard(ctx, key, trust, lab.Docs, func(_ context.Context, index int) (net.Conn, error) {
		return lab.Stream(t, index, sendConsensus(lab.Consensus, func() error {
			return n.SetSuspended(ctx, true)
		})), nil
	})
	if err == nil {
		t.Fatal("retired refresh committed")
	}
	_, err = n.refreshFromGuard(ctx, key, trust, lab.Docs, nil)
	if err != ErrSuspended {
		t.Fatal("suspension", err)
	}
	requireOK(t, n.Close())
	n = testNode(t, root)
	_, err = n.RefreshTorDirectory(ctx, key, trust)
	if err != ErrDirectory {
		t.Fatal("durable rollback")
	}
	trust.Consensus = []byte(lab.Consensus)
	reopened, err := n.RefreshTorDirectory(ctx, key, trust)
	if err != nil || reopened != current {
		t.Fatal("checkpoint did not survive", err)
	}
}

func TestSEC001AuthorityRefresh(t *testing.T) {
	ctx := t.Context()
	lab := torlab.New(t)
	n := testNode(t, t.TempDir())
	key := randomKey()
	input := TorDirectory{Authorities: []string{lab.Pin}, Certificates: map[string][]byte{lab.Pin: []byte(lab.Cert)}, Consensus: []byte(lab.Previous)}
	_, err := n.InitializeTorDirectory(ctx, key, input)
	requireOK(t, err)
	input.Certificates = nil
	old := n.directory
	for _, mode := range []string{"unavailable", "duplicate", "tampered", "ok"} {
		calls := 0
		open := func(ctx context.Context, index int) (net.Conn, error) {
			calls++
			if calls == 1 {
				return lab.Stream(t, index, sendConsensus(lab.Consensus, nil)), nil
			}
			if calls != 2 || index != 0 {
				t.Fatal("unexpected request")
			}
			body := lab.Cert
			switch mode {
			case "unavailable":
				return nil, ErrDirectory
			case "duplicate":
				body += body
			case "tampered":
				body = string(bytes.Replace([]byte(body), []byte("dir-key-published"), []byte("dir-key-forged"), 1))
			}
			return lab.Stream(t, index, sendDirectoryBody("/tor/keys/all", body, nil)), nil
		}
		status, err := n.refreshFromGuard(ctx, key, input, lab.Docs, open)
		if calls != 2 {
			t.Fatal(mode, calls)
		}
		if mode == "ok" {
			if err != nil || status.ValidAfter != lab.Snapshot.ValidAfter || n.directory == old {
				t.Fatal("not refreshed", err)
			}
		} else if err == nil || status != (DirectoryStatus{}) || n.directory != old {
			t.Fatal(mode, "accepted")
		}
	}
}
