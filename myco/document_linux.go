// Select read-only XML documents from explicitly approved local revisions.
// This operation never opens a listener or fetches a missing target.
package myco

import (
	"context"
	"strings"
)

// Document contains exactly one public resource. Errors return an empty value.
type Document struct {
	MediaType string
	Body      []byte
}

// PublicDocument expects the original request target without decoding,
// redirects or path normalization. Use only on a verified onion session
// when transport becomes available. This is the offline selection step.
func (n *Node) PublicDocument(ctx context.Context, method, target string) (Document, error) {
	if method != "GET" || len(target) > 160 {
		return Document{}, ErrPrivate
	}
	if target == "/peers" {
		return n.peerDocument(ctx)
	}
	tail, ok := strings.CutPrefix(target, "/ipns/")
	name, file, slash := strings.Cut(tail, "/")
	if !ok || !slash || file != "" && file != "feed.xml" && file != styleName {
		return Document{}, ErrPrivate
	}
	p, err := n.SharedPublication(ctx, name)
	if err != nil {
		return Document{}, err
	}
	if file == styleName {
		return Document{"text/xsl; charset=utf-8", []byte(stylesheet)}, nil
	}
	return Document{"application/xml; charset=utf-8", p.RSS}, nil
}
