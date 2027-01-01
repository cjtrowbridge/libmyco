// Connect disposable circuits only inside tests, moving opaque virtual cells.
// Verify an actual node returns approved XML and refuses every other destination.
package channel

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco"
)

func moveCell(src, dst *terminal) error {
	var cell [514]byte
	_, err := io.ReadFull(src.conn, cell[:])
	if err != nil || cell[4] != 3 || [4]byte(cell[:]) != src.id {
		return ErrLink
	}
	for _, hop := range src.hops {
		hop.read.XORKeyStream(cell[5:], cell[5:])
	}
	copy(cell[:4], dst.id[:])
	for i := 2; i >= 0; i-- {
		dst.hops[i].write.XORKeyStream(cell[5:], cell[5:])
	}
	_, err = dst.conn.Write(cell[:])
	return err
}

// The two endpoints exchange BEGIN and CONNECTED, two request fragments
// and a bounded response. Only a virtual-layer endpoint can read content.
func bridge(client, service *terminal) error {
	for _, pair := range [][2]*terminal{{client, service}, {service, client}, {client, service}, {client, service}} {
		err := moveCell(pair[0], pair[1])
		if err != nil {
			return err
		}
	}
	for range 46 {
		if moveCell(service, client) != nil {
			return nil
		}
	}
	return ErrLink
}

func get(t *testing.T, lookup Lookup, path string) []byte {
	t.Helper()
	client, host := meetingPair(t, "stream")
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	go func() {
		done <- host.ServeFeed(ctx, lookup)
	}()
	conn := client.link.conn
	err := conn.SetDeadline(time.Now().Add(3 * time.Second))
	if err != nil {
		t.Fatal(err)
	}
	send := func(cmd byte, value string) {
		err := sendRelay(conn, client.id, client.layers, 71, cmd, []byte(value))
		if err != nil {
			t.Fatal(err)
		}
	}
	send(1, ":80\x00")
	cmd, id, data, err := receiveRelay(conn, client.id, client.layers)
	if err != nil || cmd != 4 || id != 71 || len(data) != 0 {
		t.Fatal("invalid CONNECTED", err)
	}
	send(2, "GET "+path+" HTTP/1.1\r\n")
	send(2, "Host: synthetic.onion\r\n\r\n")
	var result []byte
	for {
		cmd, id, data, err = receiveRelay(conn, client.id, client.layers)
		if err != nil || id != 71 || len(result) > maxReply+512 {
			t.Fatal("stream failure", err)
		}
		if cmd == 3 && bytes.Equal(data, []byte{6}) {
			break
		}
		if cmd != 2 {
			t.Fatal("unexpected command")
		}
		result = append(result, data...)
	}
	err = <-done
	if err != nil {
		t.Fatal("service", err)
	}
	return result
}

func TestWEB002IsolatedStream(t *testing.T) {
	ctx := t.Context()
	n, err := myco.Open(ctx, myco.Config{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	key := make([]byte, 32)
	rand.Read(key)
	id, err := n.GenerateCredentials(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	p, err := n.Publish(ctx, id, myco.Feed{Title: "Test", Description: strings.Repeat("letter", 1000)}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(ctx context.Context, path string) ([]byte, bool) {
		doc, _ := n.PublicDocument(ctx, "GET", path)
		return doc.Body, strings.HasPrefix(doc.MediaType, "text/xsl")
	}
	hints := get(t, lookup, "/peers")
	_, xml, ok := bytes.Cut(hints, []byte("\r\n\r\n"))
	peers, err := myco.ParseIntroductions(xml)
	if err != nil || !ok || len(peers) != 0 || bytes.Contains(xml, []byte(p.Name)) {
		t.Fatal("private introduction", err)
	}
	base := "/ipns/" + p.Name + "/"
	err = n.AllowSharing(ctx, id, p.Name, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"", p.StyleName} {
		doc, err := n.PublicDocument(ctx, "GET", base+file)
		raw := get(t, lookup, base+file)
		header, body, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
		if err != nil || !ok || !bytes.Contains(header, []byte(doc.MediaType)) || !bytes.Equal(body, doc.Body) {
			t.Fatal("public XML differs")
		}
	}
	err = n.StopSharing(ctx, id, p.Name)
	if err != nil {
		t.Fatal(err)
	}
	denied := get(t, lookup, base)
	if !bytes.HasPrefix(denied, []byte("HTTP/1.1 404")) || !bytes.HasSuffix(denied, []byte("Content-Length: 0\r\n\r\n")) {
		t.Fatal("nonempty denial")
	}
}

func TestNET002NoProxy(t *testing.T) {
	ctx := t.Context()
	calls := 0
	lookup := func(context.Context, string) ([]byte, bool) {
		calls++
		return make([]byte, maxReply+1), false
	}
	for _, request := range []string{
		"POST /ipns/name/ HTTP/1.1", "CONNECT example.org:80 HTTP/1.1",
		"GET http://example.org/ipns/name/ HTTP/1.1", "GET /ipfs/file HTTP/1.0",
		"GET /ipns/name/ HTTP/1.1\r\nContent-Length: 3",
		"GET /ipns/name/ HTTP/1.1\r\nUpgrade: websocket",
		"GET /ipns/name/ HTTP/1.1\r\nTransfer-Encoding: chunked",
		"GET /ipns/name/ HTTP/1.1\r\n\r\nGET /ipns/name/ HTTP/1.1",
		"invalid", strings.Repeat("a", maxHeader),
	} {
		result := response(ctx, []byte(request+"\r\nHost: example.org\r\n\r\n"), lookup)
		if !bytes.HasPrefix(result, []byte("HTTP/1.1 404")) || calls != 0 {
			t.Fatal("unsupported request reached lookup")
		}
	}
	raw := response(ctx, []byte("GET /ipns/name/ HTTP/1.1\r\nHost: synthetic.onion\r\n\r\n"), lookup)
	if calls != 1 || !bytes.HasSuffix(raw, []byte("Content-Length: 0\r\n\r\n")) {
		t.Fatal("oversized reply")
	}
	if (&Circuit{}).ServeFeed(ctx, lookup) != ErrLink {
		t.Fatal("unconfirmed service")
	}
}

func TestNET002NoDestination(t *testing.T) {
	for _, target := range []string{":443\x00", "example.org:80\x00", "127.0.0.1:80\x00", ":80\x00\x01"} {
		client, host := meetingPair(t, "reject")
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		done := make(chan error, 1)
		go func() {
			done <- host.ServeFeed(ctx, func(context.Context, string) ([]byte, bool) {
				t.Error("unsupported port or host reached lookup")
				return nil, false
			})
		}()
		err := sendRelay(client.link.conn, client.id, client.layers, 31, 1, []byte(target))
		result := <-done
		cancel()
		if err != nil || result != ErrLink {
			t.Fatal("wrong destination handling", err, result)
		}
	}
}

func TestNET003ReaderCancel(t *testing.T) {
	lookup := func(context.Context, string) ([]byte, bool) {
		t.Error("lookup after cancellation")
		return nil, false
	}
	for _, mode := range []string{"closed", "canceled", "stalled"} {
		_, host := meetingPair(t, "success")
		ctx, cancel := context.WithCancel(t.Context())
		switch mode {
		case "closed":
			host.link.Close()
		case "canceled":
			cancel()
		case "stalled":
			timer := time.AfterFunc(20*time.Millisecond, cancel)
			defer timer.Stop()
		}
		err := host.ServeFeed(ctx, lookup)
		cancel()
		if mode == "closed" && err != ErrLink || mode != "closed" && err != context.Canceled {
			t.Fatal(mode, err)
		}
	}
}
