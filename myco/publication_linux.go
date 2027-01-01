// Commit a publication only after its immutable blocks are durable.
// Signed, sequential records preserve earlier revisions for offline readers.
package myco

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// Publication is an offline snapshot. Only Signed and RSS need to be passed
// to ImportPublication. Attachments transfer independently by CID.
type Publication struct {
	Record
	Feed                         Feed
	Signed, RSS                  []byte
	FeedCID, StyleCID, StyleName string
	Archived                     bool
}

func fileLink(cid, name string, size int) []byte {
	raw, _ := parseID(cid)
	link := protoBytes(nil, 0x0a, raw)
	link = protoBytes(link, 0x12, []byte(name))
	link = binary.AppendUvarint(append(link, 0x18), uint64(size))
	return protoBytes(nil, 0x12, link)
}

// UnixFS Directory (type 1) in DAG-PB. The two link names sort in this
// order and point to raw leaves. Tsize is the corresponding leaf byte count.
func directoryBlock(cid string, size int) []byte {
	node := fileLink(styleCID, styleName, len(stylesheet))
	node = append(node, fileLink(cid, "feed.xml", size)...)
	return append(node, 0x0a, 0x02, 0x08, 0x01)
}

func sequencePrefix(name string) string {
	return "myco-ipns-" + name + "-"
}

func (n *Node) latest(name string) (uint64, bool, error) {
	_, err := nameKey(name)
	if err != nil {
		return 0, false, err
	}
	entries, err := os.ReadDir(n.path())
	if err != nil {
		return 0, false, ErrStorage
	}
	var last uint64
	found := false
	prefix := sequencePrefix(name)
	for _, entry := range entries {
		text, ok := strings.CutPrefix(entry.Name(), prefix)
		if !ok {
			continue
		}
		seq, err := strconv.ParseUint(text, 10, 64)
		if err != nil || strconv.FormatUint(seq, 10) != text {
			return 0, false, ErrRecord
		}
		last = max(last, seq)
		found = true
	}
	return last, found, nil
}

func (n *Node) pointer(name string, seq uint64, now time.Time) (Publication, error) {
	f, err := n.openLocal(sequencePrefix(name) + strconv.FormatUint(seq, 10))
	if err != nil {
		return Publication{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > recordLimit+59 || info.Size() <= 59 {
		return Publication{}, ErrRecord
	}
	data := make([]byte, info.Size())
	_, err = io.ReadFull(f, data)
	if err != nil {
		return Publication{}, ErrStorage
	}
	// A local CID hint enables direct lookup. Rebuild the signed root before use.
	signed := data[59:]
	r, err := VerifyRecord(name, signed, now)
	if (err != nil && err != ErrExpired) || r.Sequence != seq {
		return Publication{}, ErrRecord
	}
	return Publication{Record: r, Signed: signed, FeedCID: string(data[:59]), StyleCID: styleCID, StyleName: styleName, Archived: err == ErrExpired}, nil
}

func (n *Node) commitFeed(ctx context.Context, r Record, signed, rss []byte) (Publication, error) {
	cid := blockID(rawCodec, rss)
	root := directoryBlock(cid, len(rss))
	if blockID(directoryCodec, root) != r.Root {
		return Publication{}, ErrBlock
	}
	f, err := readFeed(rss, r)
	if err != nil {
		return Publication{}, err
	}
	blocks := []leaf{{styleCID, []byte(stylesheet)}, {cid, rss}, {r.Root, root}}
	err = n.storeBatch(ctx, blocks, len(cid)+len(signed))
	if err != nil {
		return Publication{}, err
	}
	err = n.save(ctx, sequencePrefix(r.Name)+strconv.FormatUint(r.Sequence, 10), append([]byte(cid), signed...))
	if err != nil {
		return Publication{}, err
	}
	n.publicationChanged()
	return Publication{r, f, signed, rss, cid, styleCID, styleName, false}, nil
}

// Publish signs and stores a complete public feed locally. No announcement
// is made. Reusing the same account advances its persistent sequence.
func (n *Node) Publish(ctx context.Context, id AccountID, f Feed, expires time.Time) (Publication, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return Publication{}, err
	}
	s := n.active[id]
	if s == nil {
		return Publication{}, ErrLocked
	}
	now := time.Now().UTC()
	if !now.Before(expires) || expires.UTC().Year() > 9999 {
		return Publication{}, ErrExpired
	}
	name := id.Name()
	seq, found, err := n.latest(name)
	if err != nil {
		return Publication{}, err
	}
	if found {
		_, err = n.pointer(name, seq, now)
		if err != nil || seq == ^uint64(0) {
			return Publication{}, ErrRecord
		}
	}
	seq++
	data, err := renderFeed(f, name, seq, now)
	if err != nil {
		return Publication{}, err
	}
	root := directoryBlock(blockID(rawCodec, data), len(data))
	r := Record{name, blockID(directoryCodec, root), seq, expires.UTC()}
	return n.commitFeed(ctx, r, r.sign(s.key), data)
}

// ImportPublication verifies the expected IPNS name, ordering, canonical
// RSS and UnixFS root. No secret, live connection or serving grant is needed.
func (n *Node) ImportPublication(ctx context.Context, name string, signed, data []byte) (Publication, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.importPublication(ctx, name, signed, data)
}

func (n *Node) importPublication(ctx context.Context, name string, signed, data []byte) (Publication, error) {
	err := n.check(ctx)
	if err != nil {
		return Publication{}, err
	}
	if len(data) > MaxBlockSize {
		return Publication{}, ErrTooLarge
	}
	now := time.Now()
	r, err := VerifyRecord(name, signed, now)
	if err != nil {
		return Publication{}, err
	}
	prior, err := n.priorPublication(r, signed, now)
	if err != nil {
		return Publication{}, err
	}
	if prior.Signed != nil {
		if !bytes.Equal(prior.RSS, data) {
			return Publication{}, ErrBlock
		}
		return prior, nil
	}
	return n.commitFeed(ctx, r, bytes.Clone(signed), bytes.Clone(data))
}

// A matching revision is already local. Refuse a conflict or rollback
// before fetching blocks and again when committing the new publication.
func (n *Node) priorPublication(r Record, signed []byte, now time.Time) (Publication, error) {
	seq, found, err := n.latest(r.Name)
	if err != nil || !found {
		return Publication{}, err
	}
	previous, err := n.pointer(r.Name, seq, now)
	if err != nil {
		return Publication{}, err
	}
	if r.Sequence < seq {
		return Publication{}, ErrRollback
	}
	if r.Sequence > seq {
		return Publication{}, nil
	}
	if !bytes.Equal(signed, previous.Signed) {
		return Publication{}, ErrConflict
	}
	return n.snapshot(previous)
}

func (n *Node) snapshot(p Publication) (Publication, error) {
	data, err := n.block(p.FeedCID)
	if err != nil {
		return Publication{}, err
	}
	root, err := n.block(p.Root)
	if err != nil || !bytes.Equal(root, directoryBlock(p.FeedCID, len(data))) {
		return Publication{}, ErrBlock
	}
	_, err = n.block(styleCID)
	if err != nil {
		return Publication{}, err
	}
	f, err := readFeed(data, p.Record)
	if err != nil {
		return Publication{}, err
	}
	p.Feed = f
	p.RSS = data
	return p, nil
}

// Resolve reads the newest verified local revision, including archives.
// Check Archived before treating it as a live record. No DHT query occurs.
func (n *Node) Resolve(ctx context.Context, name string) (Publication, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return Publication{}, err
	}
	seq, found, err := n.latest(name)
	if err != nil {
		return Publication{}, err
	}
	if !found {
		return Publication{}, os.ErrNotExist
	}
	return n.revision(name, seq, time.Now())
}

// Revision checks an explicitly selected historical snapshot.
func (n *Node) Revision(ctx context.Context, name string, seq uint64) (Publication, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return Publication{}, err
	}
	_, err = nameKey(name)
	if err != nil {
		return Publication{}, err
	}
	return n.revision(name, seq, time.Now())
}

func (n *Node) revision(name string, seq uint64, now time.Time) (Publication, error) {
	p, err := n.pointer(name, seq, now)
	if err != nil {
		return Publication{}, err
	}
	return n.snapshot(p)
}
