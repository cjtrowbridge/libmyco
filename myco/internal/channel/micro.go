// Fetch only signed microdescriptor digests at the authenticated guard.
// One short directory request per step. No request for a caller-supplied URL.
package channel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

const descriptorBatch = 8
const descriptorBytes = 16 << 20

// DescriptorSync is a serial worker. Keep inputs immutable for the epoch.
// Call Step once per scheduling opportunity and discard on epoch change.
type DescriptorSync struct {
	owner    *Owner
	epoch    *directory.Consensus
	snapshot directory.Snapshot
	docs     map[[32]byte][]byte
	missing  []int
	left     int
}

// Descriptors retains only verified cached entries named by this snapshot.
// The primary's descriptor must already be provisioned independently.
func (o *Owner) Descriptors(epoch *directory.Consensus, cached map[[32]byte][]byte) (*DescriptorSync, error) {
	o.mu.Lock()
	guard, err := o.guard(epoch)
	s := o.snapshot
	o.mu.Unlock()
	if err != nil {
		return nil, err
	}
	d := &DescriptorSync{owner: o, epoch: epoch, snapshot: s, docs: make(map[[32]byte][]byte), left: descriptorBytes}
	now := time.Now()
	for i, r := range s.Relays {
		if r.NoEdConsensus {
			continue
		}
		raw := cached[r.Descriptor]
		if len(raw) == 0 {
			d.missing = append(d.missing, i)
			continue
		}
		d.left -= len(raw)
		if d.left < 0 {
			return nil, ErrLink
		}
		_, err = s.Keys(i, raw, now)
		if err != nil {
			return nil, ErrLink
		}
		d.docs[r.Descriptor] = raw
	}
	_, err = s.GuardHop(now, guard, d.docs)
	if err != nil {
		return nil, ErrLink
	}
	return d, nil
}

// Step returns the complete cache only after checking the last page.
// A nil cache with no error means another page remains.
// A failed response changes no cache entries and schedules no retry.
func (d *DescriptorSync) Step(ctx context.Context, open GuardStream) (map[[32]byte][]byte, error) {
	guard, err := d.owner.Guard(d.epoch)
	if err != nil || ctx.Err() != nil {
		return nil, ErrLink
	}
	if len(d.missing) == 0 {
		return d.docs, nil
	}
	_, err = d.snapshot.GuardHop(time.Now(), guard, d.docs)
	if err != nil {
		return nil, ErrLink
	}
	page := d.missing[:min(len(d.missing), descriptorBatch)]
	ids := make([]string, len(page))
	for i, index := range page {
		digest := d.snapshot.Relays[index].Descriptor
		ids[i] = base64.RawStdEncoding.EncodeToString(digest[:])
	}
	request := []byte("GET /tor/micro/d/" + strings.Join(ids, "-") + " HTTP/1.0\r\n\r\n")
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := open(ctx, guard)
	if err != nil {
		return nil, err
	}
	c, err := d.owner.Prepare(ctx, conn, d.epoch, guard, d.docs)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	var raw []byte
	err = c.once(ctx, func() error {
		reply, err := c.directoryStream(request)
		if err != nil {
			return err
		}
		raw, err = directoryResponse(reply)
		return err
	})
	if err != nil || len(raw) > d.left {
		return nil, ErrLink
	}
	entries, err := d.verify(page, raw)
	if err != nil {
		return nil, err
	}
	d.owner.mu.Lock()
	defer d.owner.mu.Unlock()
	if d.owner.epoch != d.epoch || ctx.Err() != nil || !time.Now().Before(d.epoch.ValidUntil) {
		return nil, ErrLink
	}
	for digest, doc := range entries {
		d.docs[digest] = doc
	}
	d.left -= len(raw)
	d.missing = d.missing[len(page):]
	if len(d.missing) > 0 {
		return nil, nil
	}
	return d.docs, nil
}

func (d *DescriptorSync) verify(page []int, raw []byte) (map[[32]byte][]byte, error) {
	wanted := make(map[[32]byte]int, len(page))
	for _, index := range page {
		wanted[d.snapshot.Relays[index].Descriptor] = index
	}
	out := make(map[[32]byte][]byte, len(page))
	for len(raw) > 0 {
		end := bytes.Index(raw, []byte("\nonion-key\n")) + 1
		if end == 0 {
			end = len(raw)
		}
		doc := raw[:end]
		raw = raw[end:]
		digest := sha256.Sum256(doc)
		index, ok := wanted[digest]
		if !ok {
			return nil, ErrLink
		}
		_, err := d.snapshot.Keys(index, doc, time.Now())
		if err != nil {
			return nil, ErrLink
		}
		delete(wanted, digest)
		out[digest] = bytes.Clone(doc)
	}
	if len(out) != len(page) {
		return nil, ErrLink
	}
	return out, nil
}
