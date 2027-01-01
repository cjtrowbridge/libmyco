// Inspect both fixed requests at an isolated terminal before joining circuits.
// Reuse only the opaque posted bytes between the upload and fetch fixtures.
package channel

import (
	"bytes"
	"context"
	"encoding/base64"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

func beginDir(p *terminal) error {
	p.stream = 1
	body, err := p.read(13)
	if err != nil || len(body) != 0 {
		return ErrLink
	}
	return p.send(4, nil)
}

func respond(p *terminal, body []byte) error {
	data := append([]byte("HTTP/1.0 200 OK\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"), body...)
	for len(data) > 0 {
		n := min(498, len(data))
		err := p.send(2, data[:n])
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return p.send(3, []byte{6})
}

func transfer(t *testing.T, ctx context.Context, doc []byte, store, fetch Target, dir, intro synthetic) (Offer, error) {
	t.Helper()
	period := fetch.period
	stored := make(chan []byte, 1)
	up := fixture(t, ctx, dir, func(p *terminal) error {
		err := beginDir(p)
		if err != nil {
			return err
		}
		header := "POST /tor/hs/3/publish HTTP/1.0\r\nContent-Length: " + strconv.Itoa(len(doc)) + "\r\n\r\n"
		var request []byte
		for len(request) < len(header)+len(doc) {
			data, err := p.read(2)
			if err != nil || len(data) == 0 {
				return ErrLink
			}
			request = append(request, data...)
		}
		body, ok := bytes.CutPrefix(request, []byte(header))
		if !ok || !bytes.Equal(body, doc) {
			return ErrLink
		}
		stored <- body
		return respond(p, nil)
	})
	err := up.Upload(ctx, store, doc, intro.hop)
	if err != nil {
		return Offer{}, err
	}
	down := fixture(t, ctx, dir, func(p *terminal) error {
		err := beginDir(p)
		if err != nil {
			return err
		}
		req, err := p.read(2)
		if err != nil || string(req) != "GET /tor/hs/3/"+base64.RawStdEncoding.EncodeToString(period.Blinded[:])+" HTTP/1.0\r\n\r\n" {
			return ErrLink
		}
		return respond(p, <-stored)
	})
	offer, seq, err := down.Fetch(ctx, fetch, nil, intro.hop)
	if seq != 3 || err != nil {
		return Offer{}, ErrLink
	}
	return offer, nil
}

func TestNET002DirectoryLimits(t *testing.T) {
	body, err := directoryResponse([]byte("HTTP/1.0 200 OK\r\n\r\nx"))
	if err != nil || string(body) != "x" {
		t.Fatal("close framing")
	}
	for _, value := range []string{
		"",
		"HTTP/1.0 200 OK\r\n folded\r\n\r\n", "bad\r\n\r\n",
		"HTTP/1.1 302 Found\r\nLocation: http://example.invalid\r\n\r\n",
		"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nx",
		"HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\nxx",
		"HTTP/1.0 200 OK\r\n\r\n" + strings.Repeat("a", maxReply+1),
	} {
		_, err := directoryResponse([]byte(value))
		if err != ErrLink {
			t.Fatalf("malformed response %.100q", value)
		}
	}
	ctx := t.Context()
	peers, _ := endpoints(t, makeKey(t))
	dir := peers[2]
	dir.hop.HSDir = true
	period := Target{hop: dir.hop, end: time.Now().Add(time.Hour), period: Period{Blinded: [32]byte{2}}}
	c := new(Circuit)
	for _, doc := range [][]byte{nil, make([]byte, maxReply+1)} {
		if c.Upload(ctx, period, doc, dir.hop) != ErrLink {
			t.Fatal("bad post")
		}
	}
	_, _, err = c.Fetch(ctx, period, nil, dir.hop)
	if err != ErrLink {
		t.Fatal("wrong role")
	}
	dir.hop.HSDir = true
	closed := fixture(t, ctx, dir, func(p *terminal) error {
		return nil
	})
	closed.link.Close()
	_, err = closed.requestStream(nil, true)
	if err != ErrLink {
		t.Fatal("closed write")
	}
	for _, mode := range []string{"cancel", "write", "deny", "stream", "empty", "invalid", "limit"} {
		child, cancel := context.WithCancel(ctx)
		c = fixture(t, ctx, dir, func(p *terminal) error {
			p.stream = 1
			_, err := p.read(13)
			if err != nil {
				return err
			}
			if mode == "cancel" {
				cancel()
				return nil
			}
			if mode == "deny" {
				return p.send(3, []byte{1})
			}
			if mode == "write" {
				err = p.send(4, nil)
				p.conn.NetConn().Close()
				return err
			}
			err = p.send(4, nil)
			if err != nil {
				return err
			}
			_, err = p.read(2)
			if err != nil {
				return err
			}
			switch mode {
			case "stream":
				p.stream++
				return p.send(2, []byte("wrong"))
			case "empty":
				return p.send(2, nil)
			case "invalid":
				return respond(p, []byte("unsigned"))
			default:
				for range 50 {
					err = p.send(2, []byte("a"))
					if err != nil {
						return err
					}
				}
				return nil
			}
		})
		_, _, err = c.Fetch(child, period, nil, dir.hop)
		cancel()
		if mode == "cancel" && err != context.Canceled || mode != "cancel" && err != ErrLink {
			t.Fatal(mode, err)
		}
		_, _, err = c.Fetch(ctx, period, nil, dir.hop)
		if err != ErrLink {
			t.Fatal("circuit reused")
		}
	}
}

func replicas(t *testing.T, identity [32]byte) (Target, Target, synthetic) {
	t.Helper()
	var dirs [8]synthetic
	var hops [8]directory.Hop
	for i := range dirs {
		peers, _ := endpoints(t, makeKey(t))
		dirs[i] = peers[2]
		dirs[i].hop.Identity[0] = byte(i + 1)
		dirs[i].hop.HSDir = true
		hops[i] = dirs[i].hop
	}
	s, docs := signedSnapshot(t, hops[:])
	now := time.Now()
	fetch, err := FetchTarget(s, docs, identity, now)
	if err != nil {
		t.Fatal(err)
	}
	stores, err := UploadTargets(s, docs, identity, fetch.number, now)
	if err != nil || len(stores) != 8 {
		t.Fatal("store replicas", err)
	}
	for _, store := range stores {
		if store.Index() == fetch.Index() {
			return store, fetch, dirs[fetch.Index()]
		}
	}
	t.Fatal("unpublished replica")
	return Target{}, Target{}, synthetic{}
}

func TestSEC001Target(t *testing.T) {
	identity := pub(makeKey(t))
	store, fetch, dir := replicas(t, identity)
	now := time.Now()
	if fetch.allows(dir.hop, true, now) || store.allows(dir.hop, false, now) || store.allows(dir.hop, true, store.end) || fetch.allows(dir.hop, false, fetch.start.Add(-1)) {
		t.Fatal("scope")
	}
	for _, change := range []func(*directory.Hop){
		func(h *directory.Hop) {
			h.Identity[0]++
		},
		func(h *directory.Hop) {
			h.Ed25519[0]++
		},
		func(h *directory.Hop) {
			h.Ntor[0]++
		},
		func(h *directory.Hop) {
			h.HSDir = false
		},
		func(h *directory.Hop) {
			h.Endpoint = directory.Hop{}.Endpoint
		},
	} {
		h := dir.hop
		change(&h)
		if fetch.allows(h, false, now) {
			t.Fatal("swapped terminal")
		}
	}
	_, err := FetchTarget(directory.Snapshot{}, nil, identity, now)
	if err == nil {
		t.Fatal("no signed time")
	}
	for _, key := range [][32]byte{{}, identity} {
		_, err = UploadTargets(directory.Snapshot{}, nil, key, 0, now)
		if err == nil {
			t.Fatal("invalid placement")
		}
	}
}
