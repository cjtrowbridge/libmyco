// Produce bounded RSS 2.0 documents with optional public profile fields.
// The reader accepts only this canonical profile and never resolves a URL.
package myco

import (
	"bytes"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

var ErrFeed = errors.New("myco: unsupported or invalid public feed")

// Feed contains only data explicitly supplied for public distribution.
// Invitation is optional additional browser copy, separate from item text.
type Feed struct {
	Title       string
	Description string
	ToxID       string
	Invitation  string
	Profiles    []string
	Posts       []Post
}

// Post.ID is a stable, feed-local identifier preserved across edits.
type Post struct {
	ID         string
	Title      string
	Text       string
	Attachment *Attachment
}

// Attachment describes an optional raw IPFS enclosure. No automatic fetch.
type Attachment struct {
	CID  string
	Size int64
	MIME string
}

type rss struct {
	XMLName xml.Name `xml:"rss"`
	Version string   `xml:"version,attr"`
	Channel channel  `xml:"channel"`
}

type channel struct {
	Title       string   `xml:"title"`
	Link        string   `xml:"link"`
	Description string   `xml:"description"`
	Date        string   `xml:"pubDate"`
	Revision    uint64   `xml:"urn:libmyco:1 revision"`
	Tox         string   `xml:"urn:libmyco:1 tox,omitempty"`
	Invitation  string   `xml:"urn:libmyco:1 invitation,omitempty"`
	Profiles    []string `xml:"urn:libmyco:1 profile"`
	Items       []item   `xml:"item"`
}

type item struct {
	ID        guid       `xml:"guid"`
	Title     string     `xml:"title,omitempty"`
	Text      string     `xml:"description"`
	Enclosure *enclosure `xml:"enclosure,omitempty"`
}

type guid struct {
	Link  bool   `xml:"isPermaLink,attr"`
	Value string `xml:",chardata"`
}

type enclosure struct {
	URL    string `xml:"url,attr"`
	Length int64  `xml:"length,attr"`
	Type   string `xml:"type,attr"`
}

func validText(text string) bool {
	if !utf8.ValidString(text) {
		return false
	}
	for _, c := range text {
		if c < 32 && c != '\n' && c != '\r' && c != '\t' || c == 0xfffe || c == 0xffff {
			return false
		}
	}
	return true
}

func validTox(id string) bool {
	if id == "" {
		return true
	}
	if len(id) != 76 {
		return false
	}
	data, err := hex.DecodeString(id)
	if err != nil || bytes.Equal(data[:32], make([]byte, 32)) {
		return false
	}
	for i := range 36 {
		data[36+i%2] ^= data[i]
	}
	return data[36] == 0 && data[37] == 0
}

func validAttachment(a Attachment) bool {
	id, err := parseID(a.CID)
	if err != nil || id[1] != rawCodec || a.Size < 0 || a.Size > MaxBlockSize || len(a.MIME) > 127 {
		return false
	}
	major, minor, ok := strings.Cut(a.MIME, "/")
	if !ok || major == "" || minor == "" {
		return false
	}
	for _, c := range major + minor {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("-.+", c)) {
			return false
		}
	}
	return true
}

func renderFeed(f Feed, name string, seq uint64, stamp time.Time) ([]byte, error) {
	size := len(f.Title) + len(f.Description) + len(f.Invitation)
	if size > MaxBlockSize || len(f.Posts) > 1024 || len(f.Profiles) > 128 || !validTox(f.ToxID) ||
		strings.TrimSpace(f.Title) == "" || strings.TrimSpace(f.Description) == "" ||
		!validText(f.Title) || !validText(f.Description) || !validText(f.Invitation) {
		return nil, ErrFeed
	}
	for _, profile := range f.Profiles {
		_, err := nameKey(profile)
		if err != nil {
			return nil, ErrFeed
		}
	}
	c := channel{Title: f.Title, Link: "ipns://" + name + "/", Description: f.Description, Date: stamp.UTC().Format(time.RFC1123Z), Revision: seq, Tox: f.ToxID, Invitation: f.Invitation, Profiles: f.Profiles}
	seen := make(map[string]bool, len(f.Posts))
	for _, p := range f.Posts {
		size += len(p.ID) + len(p.Title) + len(p.Text)
		if size > MaxBlockSize || len(p.ID) > 256 || strings.TrimSpace(p.ID) == "" || seen[p.ID] ||
			!validText(p.ID) || !validText(p.Title) || !validText(p.Text) || (p.Text == "" && p.Title == "") {
			return nil, ErrFeed
		}
		seen[p.ID] = true
		entry := item{ID: guid{Value: p.ID}, Title: p.Title, Text: p.Text}
		a := p.Attachment
		if a != nil {
			if !validAttachment(*a) {
				return nil, ErrFeed
			}
			entry.Enclosure = &enclosure{"ipfs://" + a.CID, a.Size, a.MIME}
		}
		c.Items = append(c.Items, entry)
	}
	data, err := xml.Marshal(rss{Version: "2.0", Channel: c})
	if err != nil || len(data)+len(feedPrefix) > MaxBlockSize {
		return nil, ErrTooLarge
	}
	return append([]byte(feedPrefix), data...), nil
}

// Check a byte-identical re-encoding before exposing structured data. Fixed
// fields prevent arbitrary stylesheets, URLs or injected markup in a snapshot.
func readFeed(data []byte, r Record) (Feed, error) {
	var doc rss
	payload, ok := bytes.CutPrefix(data, []byte(feedPrefix))
	if r.Sequence == 0 || !ok || len(data) > MaxBlockSize || bytes.Contains(payload, []byte("<!")) || bytes.Count(payload, []byte("<")) > 12000 || xml.Unmarshal(payload, &doc) != nil {
		return Feed{}, ErrFeed
	}
	c := doc.Channel
	stamp, err := time.Parse(time.RFC1123Z, c.Date)
	if err != nil {
		return Feed{}, ErrFeed
	}
	f := Feed{Title: c.Title, Description: c.Description, ToxID: c.Tox, Invitation: c.Invitation, Profiles: c.Profiles}
	for _, entry := range c.Items {
		p := Post{ID: entry.ID.Value, Title: entry.Title, Text: entry.Text}
		a := entry.Enclosure
		if a != nil {
			p.Attachment = &Attachment{strings.TrimPrefix(a.URL, "ipfs://"), a.Length, a.Type}
		}
		f.Posts = append(f.Posts, p)
	}
	canonical, err := renderFeed(f, r.Name, r.Sequence, stamp)
	if err != nil || !bytes.Equal(canonical, data) {
		return Feed{}, ErrFeed
	}
	return f, nil
}
