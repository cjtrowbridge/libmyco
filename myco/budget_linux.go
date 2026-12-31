// Bound installed public content and retention records under the directory lock.
// Reserve complete batches before writing any missing blocks.
package myco

import (
	"context"
	"errors"
	"math"
	"os"
	"strings"
)

const DefaultStorageBytes = 64 << 20
const MaxStorageFiles = 8192

var ErrBudget = errors.New("myco: storage allowance exhausted")

// Usage reports logical bytes in managed files, including staging leftovers.
// Filesystem metadata, unrelated files and credentials are outside this quota.
type Usage struct {
	Bytes, Limit int64
	Files        int
}

func (n *Node) Usage(ctx context.Context) (Usage, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.check(ctx)
	if err != nil {
		return Usage{}, err
	}
	return n.usage()
}

func (n *Node) usage() (Usage, error) {
	u := Usage{Limit: n.limit}
	entries, err := os.ReadDir(n.path())
	if err != nil {
		return Usage{}, ErrStorage
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, blockPrefix) && !strings.HasPrefix(name, "myco-ipns-") && !strings.HasPrefix(name, claimPrefix) && !strings.HasPrefix(name, ".myco-stage-") {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > math.MaxInt64-u.Bytes {
			return Usage{}, ErrStorage
		}
		u.Bytes += info.Size()
		u.Files++
	}
	return u, nil
}

func (n *Node) reserve(size int, files int) error {
	u, err := n.usage()
	if err != nil {
		return err
	}
	if u.Limit-u.Bytes < int64(size) || MaxStorageFiles-u.Files < files {
		return ErrBudget
	}
	return nil
}

type leaf struct {
	id   string
	data []byte
}

func (n *Node) storeBatch(ctx context.Context, blocks []leaf, pointerSize int) error {
	size := pointerSize
	count := 0
	if size > 0 {
		count++
	}
	missing := blocks[:0]
	for _, b := range blocks {
		_, err := n.block(b.id)
		if errors.Is(err, os.ErrNotExist) {
			missing = append(missing, b)
			size += len(b.data)
			count++
		} else if err != nil {
			return err
		}
	}
	if count == 0 {
		return nil
	}
	err := n.reserve(size, count)
	if err != nil {
		return err
	}
	for _, b := range missing {
		err = n.save(ctx, blockPrefix+b.id, b.data)
		if err != nil {
			return err
		}
	}
	return nil
}
