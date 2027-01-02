//go:build torcheck

// Verify bootstrap over an independently authenticated numeric Tor endpoint.
// Neither the relay nor its certificate bundle can supply the trusted roster.
package channel

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

func TestPublicSeed(t *testing.T) {
	if os.Getenv("MYCO_PUBLIC_CHECK") != "tor-project" {
		t.Skip("requires explicit public check")
	}
	reference := publicSnapshot(t)
	docs := publicCache(t, reference)
	guard := selectGuard(t, reference, docs)
	hop, err := reference.GuardHop(time.Now(), guard, docs)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	seed := DirectorySeed{Hop: hop, Stream: func(ctx context.Context) (net.Conn, error) {
		count++
		if count > 2 {
			return nil, ErrLink
		}
		return dialGuard(ctx, hop, reference.ValidUntil)
	}}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	// Preserve the compiled trust input separately from any returned data.
	err = os.WriteFile("seed-roster", []byte(strings.Join(authorities, "\n")), 0600)
	if err != nil {
		t.Fatal(err)
	}
	raw, certs, err := seed.Initial(ctx, authorities)
	if err != nil || count != 2 {
		t.Fatal("seed retrieval", count, err)
	}
	s, err := directory.Authenticate(raw, authorities, certs, time.Now(), reference.Consensus)
	if err != nil {
		t.Fatal("seed snapshot", err)
	}
	_, _, err = s.Periods(time.Now())
	if err != nil {
		t.Fatal("seed periods", err)
	}
	capture, err := json.Marshal(struct {
		Consensus    []byte
		Certificates map[string][]byte
	}{raw, certs})
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile("seed-response.tmp", capture, 0600)
	if err != nil {
		t.Fatal(err)
	}
	err = os.Rename("seed-response.tmp", "seed-response")
	if err != nil {
		t.Fatal(err)
	}
	t.Log("verified", len(raw), "consensus bytes", len(certs), "pinned certificates", len(s.Relays), "relays, same signed snapshot", s.Digest == reference.Digest)
}
