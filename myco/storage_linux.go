// Store protected records and verified objects relative to the locked Linux directory.
// Publish a fully written file with a hard link so existing names always win.
package myco

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const prefix = "myco-account-"

var ErrStorage = errors.New("myco: local storage failure")

func filename(id AccountID) string {
	return prefix + hex.EncodeToString(id[:])
}

// Keep paths anchored to the claimed directory even if its name changes.
func (n *Node) path() string {
	return "/proc/self/fd/" + strconv.FormatUint(uint64(n.dir.Fd()), 10)
}

// Accounts lists public IDs in filename order. These are unverified hints
// until LoadAccount authenticates the corresponding record.
func (n *Node) Accounts() ([]AccountID, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	err := n.ready()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(n.path())
	if err != nil {
		return nil, ErrStorage
	}
	var ids []AccountID
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		var id AccountID
		if len(name) != len(prefix)+2*len(id) || !entry.Type().IsRegular() {
			return nil, ErrCredentials
		}
		_, err = hex.Decode(id[:], []byte(name[len(prefix):]))
		if err != nil || filename(id) != name {
			return nil, ErrCredentials
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func (n *Node) openLocal(name string) (*os.File, error) {
	file, err := os.OpenFile(n.path()+"/"+name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, ErrStorage
	}
	return file, nil
}

func (n *Node) read(name string) ([]byte, error) {
	file, err := n.openLocal(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readRecord(file)
}

func readRecord(file *os.File) ([]byte, error) {
	return readSizedRecord(file, 0)
}

func readSizedRecord(file *os.File, extra int64) ([]byte, error) {
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != int64(localSize) && info.Size() != int64(localSize)+extra {
		return nil, ErrCredentials
	}
	data := make([]byte, info.Size())
	_, err = io.ReadFull(file, data)
	if err != nil {
		return nil, ErrStorage
	}
	return data, nil
}

func (n *Node) save(ctx context.Context, name string, data []byte) error {
	dir := n.path()
	tmp, err := os.CreateTemp(dir, ".myco-stage-")
	if err != nil {
		return ErrStorage
	}
	defer os.Remove(tmp.Name())
	return n.commit(ctx, tmp, name, data)
}

// stage writes, syncs and closes a disposable record before publication.
func stage(ctx context.Context, tmp *os.File, data []byte) error {
	_, err := tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil || closeErr != nil {
		return ErrStorage
	}
	return ctx.Err()
}

// commit links immutable records without replacement.
func (n *Node) commit(ctx context.Context, tmp *os.File, name string, data []byte) error {
	err := stage(ctx, tmp, data)
	if err != nil {
		return err
	}
	err = os.Link(tmp.Name(), n.path()+"/"+name)
	if errors.Is(err, os.ErrExist) {
		return os.ErrExist
	}
	if err != nil || n.dir.Sync() != nil {
		return ErrStorage
	}
	return nil
}

// Replace only an authenticated mutable record under the node lock.
func (n *Node) replaceLocal(ctx context.Context, name string, data []byte) error {
	tmp, err := os.CreateTemp(n.path(), ".myco-stage-")
	if err != nil {
		return ErrStorage
	}
	defer os.Remove(tmp.Name())
	err = stage(ctx, tmp, data)
	if err != nil {
		return err
	}
	err = os.Rename(tmp.Name(), n.path()+"/"+name)
	if err != nil || n.dir.Sync() != nil {
		return ErrStorage
	}
	return nil
}
