// Keep subscription and manual protection independent across local accounts.
// Follow protects the latest complete feed. A pin protects one exact revision.
package myco

import (
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

const claimPrefix = "myco-claim-"

var ErrProtected = errors.New("myco: revision still protected")

// Retention describes one local account's policy and the selected revision.
// A followed name can have no local revision yet. Media is never auto-pinned.
type Retention struct {
	Following, Pinned, Sharing bool
	Latest, Sequence           uint64
	Enclosures                 int
}

func claimFile(id AccountID, name, kind string) string {
	return claimPrefix + id.Name() + "-" + name + "-" + kind
}

func (n *Node) account(ctx context.Context, id AccountID, name string) (*signer, error) {
	err := n.check(ctx)
	if err != nil {
		return nil, err
	}
	s := n.active[id]
	if s == nil {
		return nil, ErrLocked
	}
	_, err = nameKey(name)
	return s, err
}

func (n *Node) claimed(path string) (bool, error) {
	f, err := n.openLocal(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != 1 {
		return false, ErrStorage
	}
	var version [1]byte
	_, err = io.ReadFull(f, version[:])
	if err != nil || version[0] != 1 {
		return false, ErrStorage
	}
	return true, nil
}

func (n *Node) changeClaim(ctx context.Context, id AccountID, name, kind string, seq uint64, add bool) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	_, err := n.account(ctx, id, name)
	if err != nil {
		return err
	}
	path := claimFile(id, name, kind)
	exists, err := n.claimed(path)
	if err != nil || exists == add {
		return err
	}
	if !add {
		if kind == "follow" && n.update != nil && n.update.id == id && n.update.name == name {
			n.update.cancel()
		}
		return n.removeLocal(ctx, path)
	}
	if kind != "follow" {
		_, err = n.revision(name, seq, time.Now())
		if err != nil {
			return err
		}
	}
	err = n.reserve(1, 1)
	if err != nil {
		return err
	}
	return n.save(ctx, path, []byte{1})
}

func (n *Node) removeLocal(ctx context.Context, path string) error {
	err := ctx.Err()
	if err != nil {
		return err
	}
	if os.Remove(n.path()+"/"+path) != nil || n.dir.Sync() != nil {
		return ErrStorage
	}
	return nil
}

// Follow tracks a name locally even before the first verified import.
func (n *Node) Follow(ctx context.Context, id AccountID, name string) error {
	return n.changeClaim(ctx, id, name, "follow", 0, true)
}

// Unfollow releases only this subscription.
func (n *Node) Unfollow(ctx context.Context, id AccountID, name string) error {
	return n.changeClaim(ctx, id, name, "follow", 0, false)
}

// Pin retains a verified feed revision and its presentation without enclosures.
func (n *Node) Pin(ctx context.Context, id AccountID, name string, seq uint64) error {
	return n.changeClaim(ctx, id, name, strconv.FormatUint(seq, 10), seq, true)
}

// Unpin releases only this account's manual claim.
func (n *Node) Unpin(ctx context.Context, id AccountID, name string, seq uint64) error {
	return n.changeClaim(ctx, id, name, strconv.FormatUint(seq, 10), seq, false)
}

// Retention reports claims for seq. Pass zero to inspect the latest.
func (n *Node) Retention(ctx context.Context, id AccountID, name string, seq uint64) (Retention, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	s, err := n.account(ctx, id, name)
	if err != nil {
		return Retention{}, err
	}
	var status Retention
	status.Following, err = n.claimed(claimFile(id, name, "follow"))
	if err != nil {
		return Retention{}, err
	}
	last, found, err := n.latest(name)
	if err != nil || !found {
		return status, err
	}
	if seq == 0 {
		seq = last
	}
	p, err := n.revision(name, seq, time.Now())
	if err != nil {
		return Retention{}, err
	}
	status.Latest = last
	status.Sequence = seq
	grant, ok := s.grants[name]
	status.Sharing = ok && grant == seq
	for _, post := range p.Feed.Posts {
		if post.Attachment != nil {
			status.Enclosures++
		}
	}
	status.Pinned, err = n.claimed(claimFile(id, name, strconv.FormatUint(seq, 10)))
	return status, err
}

// PruneRevision is an explicit store-owner operation. Never prune the newest
// record, a manual pin or an active grant. RSS includes the name and sequence,
// so other canonical revisions cannot reference this same RSS or directory.
// Preserve the common style. Enclosure references confer no protection.
func (n *Node) PruneRevision(ctx context.Context, name string, seq uint64) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return err
	}
	latest, _, err := n.latest(name)
	if err != nil {
		return err
	}
	if seq >= latest || n.granted(name, seq) {
		return ErrProtected
	}
	entries, err := os.ReadDir(n.path())
	if err != nil {
		return ErrStorage
	}
	number := strconv.FormatUint(seq, 10)
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), claimPrefix) && strings.HasSuffix(entry.Name(), "-"+name+"-"+number) {
			return ErrProtected
		}
	}
	p, err := n.revision(name, seq, time.Now())
	if err != nil {
		return err
	}
	err = n.removeLocal(ctx, sequencePrefix(name)+number)
	if err != nil {
		return err
	}
	n.publicationChanged()
	for _, cid := range []string{p.Root, p.FeedCID} {
		err = n.removeLocal(context.WithoutCancel(ctx), blockPrefix+cid)
		if err != nil {
			return err
		}
	}
	return nil
}

// Claim represents one subscription (Sequence zero) or exact manual pin.
type Claim struct {
	Name     string
	Sequence uint64
}

// Claims lists private local policy for an unlocked account in filename order.
func (n *Node) Claims(ctx context.Context, id AccountID) ([]Claim, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	_, err := n.account(ctx, id, id.Name())
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(n.path())
	if err != nil {
		return nil, ErrStorage
	}
	var result []Claim
	prefix := claimPrefix + id.Name() + "-"
	for _, entry := range entries {
		tail, ok := strings.CutPrefix(entry.Name(), prefix)
		if !ok {
			continue
		}
		name, kind, _ := strings.Cut(tail, "-")
		_, err = nameKey(name)
		if err != nil {
			return nil, ErrStorage
		}
		var seq uint64
		if kind != "follow" {
			seq, err = strconv.ParseUint(kind, 10, 64)
			if err != nil || seq == 0 || strconv.FormatUint(seq, 10) != kind {
				return nil, ErrStorage
			}
		}
		valid, err := n.claimed(entry.Name())
		if err != nil || !valid {
			return nil, ErrStorage
		}
		result = append(result, Claim{name, seq})
	}
	return result, nil
}
