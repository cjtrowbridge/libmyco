// Check the exact local publication surface, including negative responses.
// Exercise withdrawal and corruption between requests without sockets.
package myco

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWEB002ApprovedOnly(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	n := testNode(t, dir)
	id, err := n.GenerateCredentials(ctx, randomKey())
	requireOK(t, err)
	p, err := n.Publish(ctx, id, sampleFeed(), time.Now().Add(time.Hour))
	requireOK(t, err)
	base := "/ipns/" + p.Name + "/"
	deny := func(method, path string, want error) {
		t.Helper()
		if method == "GET" {
			body, style := n.lookupDocument(ctx, path)
			if body != nil || style {
				t.Fatal("private content reached service")
			}
		}
		doc, err := n.PublicDocument(ctx, method, path)
		if err != want || doc.MediaType != "" || doc.Body != nil {
			t.Fatal("nonempty or successful rejection", err)
		}
	}
	grants := func(want int) {
		t.Helper()
		status, err := n.Participation(ctx)
		if err != nil || status.SharingGrants != want {
			t.Fatal("wrong grant count", status.SharingGrants, err)
		}
	}
	grants(0)
	deny("GET", base, ErrPrivate)
	requireOK(t, n.AllowSharing(ctx, id, p.Name, 1))
	grants(1)
	body, style := n.lookupDocument(ctx, base+p.StyleName)
	if !style || string(body) != stylesheet {
		t.Fatal("wrong service stylesheet")
	}
	requireOK(t, n.StopSharing(ctx, id, p.Name))
	grants(0)
	deny("GET", base, ErrPrivate)
	deny("GET", base+p.StyleName, ErrPrivate)
	requireOK(t, n.AllowSharing(ctx, id, p.Name, 1))
	before, err := n.Usage(ctx)
	requireOK(t, err)
	for _, method := range []string{"HEAD", "POST", "PUT", "CONNECT", "TRACE", "DELETE", "get", " GET"} {
		deny(method, base, ErrPrivate)
	}
	for _, path := range []string{"/", "/ipns/" + p.Name, "//" + base, "/ipns/" + vectorName + "/", "/ipfs/" + p.Root, "http://example.org" + base, strings.Repeat("a", 161)} {
		deny("GET", path, ErrPrivate)
	}
	for _, tail := range []string{"/", "feed.html", "index.html", "feed.xml?x", "feed.xml#x", "../feed.xml", "%2e%2e/feed.xml", "feed.xml\x00", "feed.xml\r\n", "feed.xsl", p.FeedCID, helloCID} {
		deny("GET", base+tail, ErrPrivate)
	}
	for _, tail := range []string{"", "feed.xml"} {
		doc, err := n.PublicDocument(ctx, "GET", base+tail)
		requireOK(t, err)
		if doc.MediaType != "application/xml; charset=utf-8" || !bytes.Equal(doc.Body, p.RSS) {
			t.Fatal("wrong XML")
		}
		doc.Body[0] = 0
	}
	doc, err := n.PublicDocument(ctx, "GET", base+p.StyleName)
	requireOK(t, err)
	if doc.MediaType != "text/xsl; charset=utf-8" || string(doc.Body) != stylesheet {
		t.Fatal("unexpected XSLT")
	}
	after, err := n.Usage(ctx)
	requireOK(t, err)
	if before != after {
		t.Fatal("read changed storage")
	}
	requireOK(t, os.WriteFile(filepath.Join(dir, blockPrefix+p.FeedCID), nil, 0600))
	deny("GET", base, ErrBlock)
	deny("GET", base+p.StyleName, ErrBlock)
	requireOK(t, n.StopSharing(ctx, id, p.Name))
	deny("GET", base, ErrPrivate)
	deny("GET", base+p.StyleName, ErrPrivate)
}
