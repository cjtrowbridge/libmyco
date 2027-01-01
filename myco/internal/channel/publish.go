// Prepare one immutable descriptor for each overlapping upload period.
// Use dedicated circuits only. Count successful responses separately.
package channel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"math/big"
	"net"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

type publicationPeriod struct {
	intro   *Circuit
	hop     directory.Hop
	service *Service
	targets []Target
	doc     []byte
}

// Publication belongs to one serial service worker. Retain the introduction
// circuits for existing clients even if only some uploads succeed.
type Publication struct {
	owner        *Owner
	epoch        *directory.Consensus
	periods      [2]publicationPeriod
	accepted     uint16
	cursor       int
	until, renew time.Time
}

func (o *Owner) owns(epoch *directory.Consensus, c *Circuit) bool {
	if c == nil || c.link == nil || c.link.conn == nil {
		return false
	}
	conn, _ := c.link.conn.NetConn().(*ownedConn)
	o.mu.Lock()
	defer o.mu.Unlock()
	_, ok := o.links[conn]
	return ok && o.epoch == epoch
}

// Publication requires independent registered introductions and per-period revisions
// reserved by the service before exposing any descriptor bytes.
func (o *Owner) Publication(epoch *directory.Consensus, docs map[[32]byte][]byte, key ed25519.PrivateKey, revisions [2]uint64, intros [2]*Circuit) (*Publication, error) {
	if len(key) != ed25519.PrivateKeySize || intros[0] == intros[1] {
		return nil, ErrLink
	}
	o.mu.Lock()
	s := o.snapshot
	o.mu.Unlock()
	now := time.Now()
	numbers, _, err := s.Periods(now)
	if err != nil {
		return nil, ErrLink
	}
	batch := &Publication{owner: o, epoch: epoch, until: now.Add(5 * time.Minute)}
	identity := [32]byte(key[32:])
	for i, c := range intros {
		if !o.owns(epoch, c) {
			return nil, ErrLink
		}
		// Registration must be idle. Never block behind an active node callback.
		if !c.mu.TryLock() {
			return nil, ErrLink
		}
		auth, hop := c.registered, c.endpoint
		c.mu.Unlock()
		if auth == [32]byte{} || i == 1 && batch.periods[0].hop.Identity == hop.Identity {
			return nil, ErrLink
		}
		targets, err := UploadTargets(s, docs, identity, numbers[i], now)
		if err != nil || len(targets) != 8 {
			return nil, ErrLink
		}
		svc, err := NewService(auth, targets[0].period.Subcredential)
		if err != nil {
			return nil, err
		}
		doc, err := svc.Descriptor(key, numbers[i], revisions[i], hop, now)
		if err != nil {
			return nil, err
		}
		batch.periods[i] = publicationPeriod{c, hop, svc, targets, doc}
	}
	if !batch.current() {
		return nil, ErrLink
	}
	return batch, nil
}

func (p *Publication) current() bool {
	return p.owner.owns(p.epoch, p.periods[0].intro) && p.owner.owns(p.epoch, p.periods[1].intro) && time.Now().Before(p.epoch.ValidUntil)
}

// Next returns a fixed directory index. One second pass retries only the
// failed uploads. A nonzero renewal time means all sixteen were accepted.
func (p *Publication) Next() (int, time.Time, error) {
	if !p.current() {
		return -1, time.Time{}, ErrLink
	}
	if !p.renew.IsZero() {
		return -1, p.renew, nil
	}
	if !time.Now().Before(p.until) {
		return -1, time.Time{}, ErrLink
	}
	for p.cursor < 32 {
		i := p.cursor % 16
		if p.accepted&(1<<i) == 0 {
			return p.periods[i/8].targets[i%8].Index(), time.Time{}, nil
		}
		p.cursor++
	}
	return -1, time.Time{}, ErrLink
}

// Post consumes an isolated primary connection for the next selected target.
// No server response can provide a replacement endpoint.
func (p *Publication) Post(ctx context.Context, conn net.Conn, guard int, docs map[[32]byte][]byte) error {
	endpoint, _, err := p.Next()
	if err != nil || endpoint < 0 || ctx.Err() != nil {
		conn.Close()
		return ErrLink
	}
	ctx, cancel := context.WithDeadline(ctx, p.until)
	defer cancel()
	i := p.cursor % 16
	p.cursor++
	slot := &p.periods[i/8]
	c, err := p.owner.Build(ctx, conn, p.epoch, guard, endpoint, docs)
	if err != nil {
		return err
	}
	defer c.Close()
	err = c.Upload(ctx, slot.targets[i%8], slot.doc, slot.hop)
	if err != nil || ctx.Err() != nil || !p.current() {
		return ErrLink
	}
	p.accepted |= 1 << i
	if p.accepted == 0xffff {
		jitter, err := rand.Int(rand.Reader, big.NewInt(int64(time.Hour)))
		if err != nil {
			return ErrLink
		}
		p.renew = time.Now().Add(time.Hour + time.Duration(jitter.Int64()))
	}
	return nil
}

// UploadPeriods checks signed rotation inputs before reserving counters.
func (o *Owner) UploadPeriods(epoch *directory.Consensus) ([2]uint64, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if epoch == nil || epoch != o.epoch {
		return [2]uint64{}, ErrLink
	}
	periods, _, err := o.snapshot.Periods(time.Now())
	return periods, err
}

// Close retires both registrations, including after an uncertain upload.
func (p *Publication) Close() {
	for _, slot := range p.periods {
		slot.intro.Close()
	}
}

// Dispatch consumes a finite upload budget, leaving introductions available
// until the worker explicitly closes them. Source errors pause the batch.
func (p *Publication) Dispatch(ctx context.Context, docs map[[32]byte][]byte, open func(context.Context, int) (net.Conn, error)) (time.Time, error) {
	ctx, cancel := context.WithDeadline(ctx, p.until)
	defer cancel()
	for {
		err := ctx.Err()
		if err != nil {
			return time.Time{}, err
		}
		_, renew, err := p.Next()
		if err != nil || !renew.IsZero() {
			return renew, err
		}
		guard, err := p.owner.Guard(p.epoch)
		if err != nil {
			return time.Time{}, err
		}
		conn, err := open(ctx, guard)
		if err != nil {
			return time.Time{}, err
		}
		// Post advances the cursor even when the directory rejects an upload.
		// Next checks retirement and retries each missing receipt at most once.
		_ = p.Post(ctx, conn, guard, docs)
	}
}

// Join receives one introduction for a published period. The caller must
// already own an independent rendezvous circuit. No remote input opens one.
func (o *Owner) Join(ctx context.Context, p *Publication, slot int, meeting *Circuit) error {
	if p == nil || p.owner != o || slot < 0 || slot >= len(p.periods) || !p.current() || !p.owner.owns(p.epoch, meeting) {
		return ErrLink
	}
	for _, period := range p.periods {
		if meeting.endpoint.Identity == period.hop.Identity {
			return ErrLink
		}
	}
	period := p.periods[slot]
	raw, err := period.intro.Receive(ctx)
	if err != nil || !p.current() {
		return ErrLink
	}
	return meeting.Join(ctx, period.service, raw)
}
