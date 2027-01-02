//go:build torcheck

// Replay a public seed response in an offline, external host.
// Trust only the separately supplied roster and a fresh local key.
package main

import (
	"crypto/rand"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco"
)

func TestPublicDirectory(t *testing.T) {
	read := func(name string, limit int64) []byte {
		t.Helper()
		f, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil || int64(len(raw)) > limit {
			t.Fatal("invalid fixture", name)
		}
		return raw
	}
	pins := strings.Fields(string(read("seed-roster", 512)))
	var response struct {
		Consensus    []byte
		Certificates map[string][]byte
	}
	err := json.Unmarshal(read("seed-response", 12<<20), &response)
	if err != nil || len(pins) != 9 || len(response.Consensus) == 0 {
		t.Fatal("invalid public input")
	}
	input := myco.TorDirectory{Authorities: pins, Certificates: response.Certificates, Consensus: response.Consensus}
	ctx := t.Context()
	cfg := myco.Config{DataDir: t.TempDir()}
	key := make([]byte, 32)
	rand.Read(key)
	defer clear(key)
	n, err := myco.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	first, err := n.InitializeTorDirectory(ctx, key, input)
	if err != nil || !time.Now().Before(first.ValidUntil) {
		t.Fatal("initialization", err)
	}
	err = n.Close()
	if err != nil {
		t.Fatal(err)
	}
	again, err := myco.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	reject := func() {
		t.Helper()
		status, err := again.RefreshTorDirectory(ctx, key, input)
		if err != myco.ErrDirectory || status != (myco.DirectoryStatus{}) {
			t.Fatal("accepted altered input")
		}
	}
	key[0] ^= 1
	reject()
	key[0] ^= 1
	input.Authorities = pins[:8]
	reject()
	input.Authorities = pins
	offset := len(input.Consensus) / 2
	input.Consensus[offset] ^= 1
	reject()
	input.Consensus[offset] ^= 1
	current, err := again.RefreshTorDirectory(ctx, key, input)
	if err != nil || current != first {
		t.Fatal("verified restart", err)
	}
}
