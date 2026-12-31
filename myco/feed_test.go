// Exercise RSS and XSLT boundaries independently of publication storage.
// Verify the exact public profile and reject unsafe or lossy representations.
package myco

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestWEB003Metadata(t *testing.T) {
	for _, change := range []func(*Feed){
		func(f *Feed) {
			f.ToxID = "bad"
		},
		func(f *Feed) {
			f.ToxID = strings.Repeat("0", 76)
		},
		func(f *Feed) {
			f.ToxID = strings.Repeat("1", 76)
		},
		func(f *Feed) {
			f.Profiles = []string{"javascript:x"}
		},
		func(f *Feed) {
			f.Invitation = "\xff"
		},
		func(f *Feed) {
			f.Posts[0].Title = "\x00"
		},
		func(f *Feed) {
			f.Posts = append(f.Posts, f.Posts[0])
		},
		func(f *Feed) {
			f.Posts[0].Attachment.CID = "https://example.org"
		},
		func(f *Feed) {
			f.Posts[0].Attachment.MIME = "text"
		},
		func(f *Feed) {
			f.Posts[0].Attachment.MIME = "text/a;b"
		},
	} {
		f := sampleFeed()
		change(&f)
		_, err := renderFeed(f, vectorName, 1, time.Now())
		if err != ErrFeed {
			t.Fatal("bad field accepted", err)
		}
	}
	f := sampleFeed()
	f.Title = strings.Repeat("&", MaxBlockSize/4)
	_, err := renderFeed(f, vectorName, 1, time.Now())
	if err != ErrTooLarge {
		t.Fatal("escaped size", err)
	}
}

func TestWEB001ControlledStyle(t *testing.T) {
	f := sampleFeed()
	f.Title = "日本語\t\r\n&<"
	r := Record{Name: vectorName, Sequence: 1}
	data, err := renderFeed(f, r.Name, 1, time.Unix(0, 0))
	requireOK(t, err)
	got, err := readFeed(data, r)
	requireOK(t, err)
	if !reflect.DeepEqual(got, f) || bytes.Contains(data, []byte("<script")) || bytes.Contains(bytes.Split(data, []byte("<item>"))[1], []byte(f.Invitation)) {
		t.Fatal("changed public fields")
	}
	for _, unsafe := range []string{"<script", "<img", "document(", "<xsl:include", "<xsl:import", "disable-output-escaping", "@import", "url("} {
		if strings.Contains(stylesheet, unsafe) {
			t.Fatal("uncontrolled style", unsafe)
		}
	}
	for _, pair := range [][2]string{
		{styleName, "https://example.org/style"}, {"1970", "XXXX"}, {"2.0", "3.0"}, {"<rss", "<!DOCTYPE rss><rss"}, {"<rss", strings.Repeat("<a>", 12001) + "<rss"}, {"<item>", "<item><script/>"}, {"</rss>", ""},
	} {
		bad := bytes.Replace(data, []byte(pair[0]), []byte(pair[1]), 1)
		_, err = readFeed(bad, r)
		if err != ErrFeed {
			t.Fatal("accepted unsupported XML", pair[0])
		}
	}
}
