// Connect disposable circuits only inside tests, moving opaque virtual cells.
// Reject arbitrary destinations and check interruption.
package channel

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/testdata/torlab"
)

var moveCell = torlab.MoveCell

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

func TestNET002NoProxy(t *testing.T) {
	ctx := t.Context()
	calls := 0
	lookup := func(context.Context, string) ([]byte, bool) {
		calls++
		return make([]byte, maxReply+1), false
	}
	for _, request := range []string{
		"POST /ipns/k1/ HTTP/1.1", "CONNECT example.org:80 HTTP/1.1",
		"GET http://example.org/ipns/k1/ HTTP/1.1", "GET /ipfs/file HTTP/1.0",
		"GET /ipns/k1/ HTTP/1.1\r\nContent-Length: 3",
		"GET /ipns/k1/ HTTP/1.1\r\nUpgrade: websocket",
		"GET /ipns/k1/ HTTP/1.1\r\nTransfer-Encoding: chunked",
		"GET /ipns/k1/ HTTP/1.1\r\n\r\nGET /ipns/k1/ HTTP/1.1",
		"invalid", strings.Repeat("a", maxHeader),
	} {
		result := response(ctx, []byte(request+"\r\nHost: example.org\r\n\r\n"), lookup)
		if !bytes.HasPrefix(result, []byte("HTTP/1.1 404")) || calls != 0 {
			t.Fatal("unsupported request reached lookup")
		}
	}
	raw := response(ctx, []byte("GET /ipns/k1/ HTTP/1.1\r\nHost: synthetic.onion\r\n\r\n"), lookup)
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

func TestNET002PeerFeedBoundary(t *testing.T) {
	ctx := t.Context()
	for _, mode := range []string{"style", "large", "missing", "ok"} {
		client, host := meetingPair(t, "block")
		done := make(chan error, 1)
		go func() {
			done <- host.ServeFeed(ctx, func(_ context.Context, path string) ([]byte, bool) {
				if path != "/peers" {
					t.Error("wrong request")
				}
				switch mode {
				case "missing":
					return nil, false
				case "large":
					return make([]byte, 16385), false
				}
				return []byte("<rss/>"), mode == "style"
			})
		}()
		_, wrong := client.PeerFeed(ctx, [32]byte{1})
		if wrong != ErrLink {
			t.Fatal("wrong service")
		}
		body, err := client.PeerFeed(ctx, client.onion)
		if mode == "ok" {
			if err != nil || string(body) != "<rss/>" {
				t.Fatal(mode, err)
			}
		} else if err != ErrLink || body != nil {
			t.Fatal("unexpected response", mode, err)
		}
		err = <-done
		if err != nil {
			t.Fatal("service", err)
		}
		_, err = client.PeerFeed(ctx, client.onion)
		if err != ErrLink {
			t.Fatal("reused circuit")
		}
	}
}

func TestNET002MalformedRequestCells(t *testing.T) {
	for _, mode := range []string{"empty", "switch", "fragments", "oversize", "truncated", "write"} {
		client, host := meetingPair(t, "block")
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		done := make(chan error, 1)
		go func() {
			done <- host.ServeFeed(ctx, func(context.Context, string) ([]byte, bool) {
				if mode != "write" {
					t.Error("malformed request reached document lookup")
				}
				host.link.Close()
				return []byte("unavailable"), false
			})
		}()
		conn := client.link.conn
		err := sendRelay(conn, client.id, client.layers, 1, 1, []byte(":80\x00"))
		if err != nil {
			t.Fatal(err)
		}
		cmd, id, _, err := receiveRelay(conn, client.id, client.layers)
		if err != nil || cmd != 4 || id != 1 {
			t.Fatal("not connected", err)
		}
		part := []byte("x")
		count := 1
		switch mode {
		case "empty":
			part = nil
		case "switch":
			id = 2
		case "fragments":
			count = 20
		case "oversize":
			part = bytes.Repeat([]byte{'x'}, 498)
			count = 17
		case "truncated":
			client.Close()
			count = 0
		case "write":
			part = []byte("GET /peers HTTP/1.0\r\n\r\n")
		}
		for range count {
			err = sendRelay(conn, client.id, client.layers, id, 2, part)
			if err != nil {
				t.Fatal(mode, err)
			}
		}
		result := <-done
		cancel()
		if result != ErrLink {
			t.Fatal(mode, result)
		}
	}
}

func TestNET003PeerReplyInterrupted(t *testing.T) {
	for _, mode := range []string{"stream", "partial"} {
		client, host := meetingPair(t, "block")
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		done := make(chan error, 1)
		go func() {
			defer host.Close()
			conn := host.link.conn
			cmd, id, _, err := receiveRelay(conn, host.id, host.layers)
			if err != nil || cmd != 1 || id != 1 {
				done <- ErrLink
				return
			}
			if mode == "stream" {
				done <- sendRelay(conn, host.id, host.layers, 2, 4, nil)
				return
			}
			err = sendRelay(conn, host.id, host.layers, 1, 4, nil)
			if err != nil {
				done <- err
				return
			}
			cmd, id, _, err = receiveRelay(conn, host.id, host.layers)
			if err != nil || cmd != 2 || id != 1 {
				done <- ErrLink
				return
			}
			done <- sendRelay(conn, host.id, host.layers, 1, 2, []byte(xmlHeader(20, false)+"<rss>"))
		}()
		raw, err := client.PeerFeed(ctx, client.onion)
		cancel()
		if err != ErrLink || raw != nil || <-done != nil {
			t.Fatal(mode, err)
		}
	}
}

func TestNET002ProfilePath(t *testing.T) {
	c, host := meetingPair(t, "block")
	done := make(chan error, 1)
	go func() {
		done <- host.ServeFeed(t.Context(), func(_ context.Context, target string) ([]byte, bool) {
			if target != "/ipns/k1/" {
				t.Error("unsafe path", target)
			}
			return []byte("<rss/>"), false
		})
	}()
	for _, bad := range []string{"", "k../", "kabc\r\nHost: other", "k%2f", "K1"} {
		_, err := c.Profile(t.Context(), c.onion, bad, "")
		if err != ErrLink {
			t.Fatal("profile path")
		}
	}
	_, err := c.Profile(t.Context(), c.onion, "k1", "b../")
	if err != ErrLink {
		t.Fatal("stylesheet path")
	}
	body, err := c.Profile(t.Context(), c.onion, "k1", "")
	if err != nil || string(body) != "<rss/>" || <-done != nil {
		t.Fatal("valid request after path refusals")
	}
}

func TestWEB002DocumentRequests(t *testing.T) {
	const start = "GET /peers HTTP/1.1\r\n"
	const host = "Host: synthetic.onion\r\n"
	const end = "\r\n\r\n"
	browser := "hOsT:\tSYNTHETIC.onion:80 \r\nUser-Agent: Example/1.0\r\nAccept: application/xml, */*\r\nConnection: keep-alive\r\nContent-Length: 0"
	for _, path := range []string{"/peers", "/ipns/k1/", "/ipns/k1/feed.xml", "/ipns/k1/feed-b" + strings.Repeat("2", 58) + ".xsl"} {
		for _, tail := range []string{" HTTP/1.0", " HTTP/1.1\r\n" + browser} {
			if documentTarget([]byte("GET "+path+tail+end)) != path {
				t.Fatal("lost approved target", path)
			}
		}
	}
	prefix := start + host + "X-Pad: "
	limit := prefix + strings.Repeat("a", maxHeader-len(prefix)-len(end))
	if documentTarget([]byte(limit+end)) != "/peers" || documentTarget([]byte(limit+"a"+end)) != "" {
		t.Fatal("header limit")
	}
	for _, bad := range []string{
		"", start + "\r\n", start + host, start + host + "\r\nbody", "GET /peers HTTP/2.0" + end,
		"GET /peers?url=example.org HTTP/1.0" + end, "GET /ipns/k1/../ HTTP/1.0" + end,
		"GET /ipns/k1/feed-b0.xsl HTTP/1.0" + end, "GET /ipns/k1/%2f HTTP/1.0" + end,
		"GET /ipns/k1 HTTP/1.0" + end, "GET /ipns/k1/feed.xml#x HTTP/1.0" + end,
		"GET /peers HTTP/1.0\r\nHost: " + end, start + "Host: x:81" + end,
	} {
		if documentTarget([]byte(bad)) != "" {
			t.Fatalf("accepted %q", bad)
		}
	}
	for _, field := range []string{
		"HOST: duplicate", "Host : x", " malformed", ": empty", "X: a\nb", "X: a\rb",
		"X: a\x7f", "X: a\x00", "X: a\r\n more", "X", "ExpeCt: 100-continue",
		"Content-Length: 0\r\ncontent-length: 0", "Trailer: X", "Transfer-Encoding: identity",
		"Upgrade:", "Content-Length: +0", "X: ok\r\n\r\nGET /peers HTTP/1.0",
	} {
		if documentTarget([]byte(start+host+field+end)) != "" {
			t.Fatalf("accepted field %q", field)
		}
	}
}
