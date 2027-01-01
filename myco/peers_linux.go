// Share a bounded list of public bootstrap hints without using contact tables.
// Reading a hint never authorizes a peer, establishes a route or causes I/O.
package myco

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"slices"
	"strings"
	"time"
)

const MaxIntroductions = 32
const peerPrefix = xml.Header + `<rss version="2.0" xmlns:myco="urn:libmyco:peers:1"><channel><title>Myco introductions</title><link>https://github.com/cjtrowbridge/libmyco</link><description>Public onion bootstrap hints</description>`
const peerSuffix = "</channel></rss>"

var ErrIntroduction = errors.New("myco: invalid public introduction")

// Introduction is a temporary public bootstrap hint. Protocol is ipfs
// (Ed25519 Peer ID as base36 CID) or tox (uppercase bootstrap key hex).
// Port is a virtual onion port. Expires is UTC Unix seconds, at most 24h away.
type Introduction struct {
	Protocol string `xml:"protocol,attr"`
	Onion    string `xml:"onion,attr"`
	Port     uint16 `xml:"port,attr"`
	Identity string `xml:"identity,attr"`
	Expires  int64  `xml:"expires,attr"`
}

type peerItem struct {
	XMLName xml.Name     `xml:"item"`
	Title   string       `xml:"title"`
	Hint    Introduction `xml:"myco:bootstrap"`
}

func onionKey(name string) ([32]byte, bool) {
	if len(name) != 62 || !strings.HasSuffix(name, ".onion") {
		return [32]byte{}, false
	}
	raw, err := base32.StdEncoding.DecodeString(strings.ToUpper(name[:56]))
	if err != nil || len(raw) != 35 {
		return [32]byte{}, false
	}
	key := [32]byte(raw)
	return key, key != [32]byte{} && onionAddress(key) == name
}

func (p Introduction) valid(now int64) bool {
	_, ok := onionKey(p.Onion)
	if !ok || p.Port == 0 || p.Expires <= now || now != 0 && p.Expires > now+86400 {
		return false
	}
	switch p.Protocol {
	case "ipfs":
		key, err := nameKey(p.Identity)
		return err == nil && key != AccountID{}
	case "tox":
		if len(p.Identity) != 64 || strings.ToUpper(p.Identity) != p.Identity {
			return false
		}
		raw, err := hex.DecodeString(p.Identity)
		return err == nil && [32]byte(raw) != [32]byte{}
	}
	return false
}

func uniquePeers(peers []Introduction, now int64) bool {
	if len(peers) > MaxIntroductions {
		return false
	}
	for i, p := range peers {
		if !p.valid(now) {
			return false
		}
		for _, prior := range peers[:i] {
			if prior.Identity == p.Identity || prior.Onion == p.Onion && prior.Port == p.Port {
				return false
			}
		}
	}
	return true
}

// SetPublicIntroductions replaces only the current session's authorized
// public listings. Pass nil to withdraw all. Earlier readers may keep copies.
// Never pass private contacts or promote received hints automatically.
func (n *Node) SetPublicIntroductions(ctx context.Context, peers []Introduction) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return err
	}
	if n.suspended && len(peers) > 0 {
		return ErrSuspended
	}
	if !uniquePeers(peers, time.Now().Unix()) {
		return ErrIntroduction
	}
	n.introductions = slices.Clone(peers)
	return nil
}

func peerRSS(peers []Introduction, now int64) []byte {
	body := []byte(peerPrefix)
	for _, p := range peers {
		if p.Expires <= now {
			continue
		}
		raw, _ := xml.Marshal(peerItem{Title: p.Protocol + " bootstrap", Hint: p})
		body = append(body, raw...)
	}
	return append(body, peerSuffix...)
}

func (n *Node) peerDocument(ctx context.Context) (Document, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.serving(ctx)
	if err != nil {
		return Document{}, err
	}
	return Document{"application/xml; charset=utf-8", peerRSS(n.introductions, time.Now().Unix())}, nil
}

// ParseIntroductions accepts only canonical version 1 RSS, bounded before
// XML decoding. Empty or wholly expired lists have no usable introductions.
func ParseIntroductions(raw []byte) ([]Introduction, error) {
	if len(raw) > 16<<10 || !bytes.HasPrefix(raw, []byte(peerPrefix)) || bytes.Contains(raw, []byte("<!")) || bytes.Count(raw, []byte("<")) > 220 {
		return nil, ErrIntroduction
	}
	var feed struct {
		Peers []Introduction `xml:"channel>item>bootstrap"`
	}
	if xml.Unmarshal(raw, &feed) != nil || len(feed.Peers) > MaxIntroductions {
		return nil, ErrIntroduction
	}
	now := time.Now().Unix()
	valid := make([]Introduction, 0, len(feed.Peers))
	for _, p := range feed.Peers {
		if p.Expires > now {
			valid = append(valid, p)
		}
	}
	if !uniquePeers(feed.Peers, 0) || !uniquePeers(valid, now) || !bytes.Equal(raw, peerRSS(feed.Peers, 0)) {
		return nil, ErrIntroduction
	}
	return valid, nil
}
