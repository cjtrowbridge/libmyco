// Cut delivery before admission and after a successful cache write.
// Check that an incorrect echo cannot be mistaken for acceptance.
package channel

import (
	"context"
	"testing"
)

func TestNET003ListingInterruption(t *testing.T) {
	ctx := t.Context()
	for _, mode := range []string{"claim", "value", "echo", "changed"} {
		client, host := meetingPair(t, "block")
		a, b := devices(t)
		claim := make([]byte, 122)
		copy(claim, []byte{121, 8, 2, 18, 34, 18, 32})
		value := []byte{2, 8, 0}
		allow := func() bool {
			if mode == "claim" {
				arm(client, 1)
			}
			return true
		}
		if client.Announce(ctx, client.onion, a, nil, value, allow) != ErrLink || client.Announce(ctx, [32]byte{}, a, claim, value, allow) != ErrLink {
			t.Fatal("invalid inputs")
		}
		entered := false
		local := Resources{Peer: b, Register: func(_ context.Context, _ []byte, got []byte) error {
			entered = true
			if mode == "echo" {
				arm(host, 1)
			}
			if mode == "changed" {
				got[2]++
			}
			return nil
		}}
		invalid := local
		invalid.Routing = true
		if invalid.valid() {
			t.Fatal("ambiguous role")
		}
		done := make(chan error, 1)
		go func() {
			done <- host.serve(ctx, local)
		}()
		if mode == "value" {
			value = []byte{0}
		}
		err := client.Announce(ctx, client.onion, a, claim, value, allow)
		served := <-done
		if err != ErrLink || entered != (mode == "echo" || mode == "changed") || (served == nil) != (mode == "changed") {
			t.Fatal(mode, err, entered, served)
		}
	}
}
