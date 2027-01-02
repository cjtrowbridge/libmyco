// Fetch only signed microdescriptor digests on a pinned seed or authenticated guard.
// One short directory request per step. No request for a caller-supplied URL.
package channel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net"
	"strings"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

const descriptorBatch = 128
const pageLimit = 256 << 10
const descriptorBytes = 16 << 20

// DescriptorSync is a serial worker. Keep inputs immutable for the epoch.
// Call Step once per scheduling opportunity and discard on epoch change.
type DescriptorSync struct {
	seed     *DirectorySeed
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
	return o.descriptors(epoch, cached, nil)
}

// ColdDescriptors requests the entire eligible set in signed order. Never
// ask the seed for a particular sampled guard or expose the guard selection.
func (o *Owner) ColdDescriptors(epoch *directory.Consensus, seed DirectorySeed) (*DescriptorSync, error) {
	if !seed.valid() {
		return nil, ErrLink
	}
	return o.descriptors(epoch, nil, &seed)
}

func (o *Owner) descriptors(epoch *directory.Consensus, cached map[[32]byte][]byte, seed *DirectorySeed) (*DescriptorSync, error) {
	o.mu.Lock()
	guard, err := o.guard(epoch)
	s := o.snapshot
	o.mu.Unlock()
	if err != nil {
		return nil, err
	}
	d := &DescriptorSync{seed: seed, owner: o, epoch: epoch, snapshot: s, docs: make(map[[32]byte][]byte), left: descriptorBytes}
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
	if seed == nil {
		_, err = s.GuardHop(now, guard, d.docs)
		if err != nil {
			return nil, ErrLink
		}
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
	page := d.missing[:min(len(d.missing), descriptorBatch)]
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c, err := d.link(ctx, guard, open)
	if err != nil {
		return nil, err
	}
	entries, err := d.fetchPage(ctx, c, page)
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
		d.left -= len(doc)
	}
	d.missing = d.missing[len(page):]
	if len(d.missing) > 0 {
		return nil, nil
	}
	return d.docs, nil
}

// fetchPage consumes one dedicated circuit and never publishes partial results.
func (d *DescriptorSync) fetchPage(ctx context.Context, c *Circuit, page []int) (map[[32]byte][]byte, error) {
	defer c.Close()
	if len(page) == 0 || len(page) > descriptorBatch {
		return nil, ErrLink
	}
	ids := make([]string, len(page))
	for i, index := range page {
		digest := d.snapshot.Relays[index].Descriptor
		ids[i] = base64.RawStdEncoding.EncodeToString(digest[:])
	}
	request := []byte("GET /tor/micro/d/" + strings.Join(ids, "-") + " HTTP/1.0\r\n\r\n")
	var raw []byte
	err := c.once(ctx, func() error {
		var err error
		raw, err = c.directoryStream(request, min(pageLimit, d.left), 600)
		return err
	})
	if err != nil {
		return nil, ErrLink
	}
	return d.verify(page, raw)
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

func (d *DescriptorSync) link(ctx context.Context, guard int, open GuardStream) (*Circuit, error) {
	if d.seed != nil {
		conn, err := d.owner.acquire(ctx, d.epoch, guard, func(wait context.Context, _ int) (net.Conn, error) {
			return d.seed.Stream(wait)
		}, false)
		if err != nil {
			return nil, err
		}
		return d.owner.attach(ctx, conn, d.epoch, func(_ *Primaries, link net.Conn, _ directory.Snapshot) (*Circuit, error) {
			return buildFirst(ctx, link, d.seed.Hop, nil)
		})
	}
	_, err := d.snapshot.GuardHop(time.Now(), guard, d.docs)
	if err != nil || open == nil {
		return nil, ErrLink
	}
	conn, err := d.owner.Acquire(ctx, d.epoch, guard, open)
	if err != nil {
		return nil, err
	}
	return d.owner.Prepare(ctx, conn, d.epoch, guard, d.docs)
}
