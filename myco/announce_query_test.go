// Check the final Tox announcement hop against separately framed replies.
// No network address supplied by a peer is used by this fixture.
package myco

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
)

func directoryPair(t *testing.T, target [32]byte, mode string, count *int) announcementPaths {
	t.Helper()
	var paths announcementPaths
	var nodes, pings, stored, search [2][32]byte
	for i := range nodes {
		rand.Read(nodes[i][:])
		rand.Read(pings[i][:])
		paths.pins[i] = public(nodes[i])
	}
	paths.query = func(ctx context.Context, slot int, raw []byte) ([]byte, error) {
		(*count)++
		until, ok := ctx.Deadline()
		if !ok || time.Until(until) > 15*time.Second || *count > 6 || len(raw) != 177 || raw[0] != 131 {
			t.Fatal("request budget")
		}
		key := [32]byte(raw[25:])
		nonce := [24]byte(raw[1:])
		body, ok := box.Open(nil, raw[57:], &nonce, &key, &nodes[slot])
		if !ok || [32]byte(body[32:]) != target {
			t.Fatal("unrecognized query")
		}
		challenge, data := [32]byte(body), [32]byte(body[64:])
		status := byte(0)
		value := pings[slot]
		if key == target {
			if data == [32]byte{} {
				t.Fatal("no return key")
			}
			if challenge != [32]byte{} {
				if challenge != pings[slot] {
					t.Fatal("wrong challenge")
				}
				if mode != "repeat" {
					stored[slot] = data
					status = 2
				}
			}
		} else {
			if challenge != [32]byte{} || data != [32]byte{} || key == search[1-slot] {
				t.Fatal("search linkage")
			}
			search[slot] = key
			if stored[slot] != [32]byte{} && mode != "missing" {
				status = 1
				value = stored[slot]
			}
			if mode == "mismatch" && slot == 1 {
				value = public([32]byte(randomKey()))
			}
			if mode == "invalid" {
				value = [32]byte{}
			}
		}
		reply := append([]byte{status}, value[:]...)
		reply = append(reply, testHint(2, 39)...)
		if mode == "hint" {
			reply[33] = 7
		}
		rand.Read(nonce[:])
		out := append([]byte{132}, body[96:]...)
		out = append(out, nonce[:]...)
		out = box.Seal(out, reply, &nonce, &key, &nodes[slot])
		switch mode {
		case "echo":
			out[1] ^= 1
		case "truncated":
			out = out[:81]
		case "tag":
			out[35] ^= 1
		}
		return out, nil
	}
	return paths
}

func announcedDestination(t *testing.T, ctx context.Context, one, two *Node, a, b string) [32]byte {
	t.Helper()
	target, err := toxKey(b)
	requireOK(t, err)
	count := 0
	paths := directoryPair(t, target, "", &count)
	published, err := two.returnKey(ctx, b, a, paths, true)
	requireOK(t, err)
	found, err := one.returnKey(ctx, a, b, paths, false)
	if err != nil || count != 6 || found != published {
		t.Fatal("unconfirmed destination", count, err)
	}
	return found
}

func TestINT002ReturnKey(t *testing.T) {
	ctx := t.Context()
	n := testNode(t, t.TempDir())
	other := testNode(t, t.TempDir())
	a, err := n.CreateToxIdentity(ctx, randomKey())
	requireOK(t, err)
	b, err := other.CreateToxIdentity(ctx, randomKey())
	requireOK(t, err)
	requireOK(t, n.SetContact(ctx, a, b, Approved))
	target, err := toxKey(b)
	requireOK(t, err)
	count := 0
	paths := directoryPair(t, target, "", &count)
	_, err = other.returnKey(ctx, b, a, paths, true)
	if err != ErrContact || count != 0 {
		t.Fatal("unapproved announcement")
	}
	requireOK(t, other.SetContact(ctx, b, a, Approved))
	for _, mode := range []string{"duplicate", "wrong", "repeat", "hint", "truncated", "tag", "echo", "invalid", "missing", "mismatch", "withdraw"} {
		count = 0
		paths = directoryPair(t, target, mode, &count)
		switch mode {
		case "duplicate":
			paths.pins[1] = paths.pins[0]
		case "wrong":
			paths.pins[1] = target
		case "withdraw":
			paths.query = func(wait context.Context, _ int, _ []byte) ([]byte, error) {
				count++
				_, err := other.returnKey(ctx, b, a, paths, true)
				if err != ErrContact {
					t.Fatal("concurrent registration")
				}
				requireOK(t, other.SetContact(ctx, b, a, Blocked))
				if wait.Err() != context.Canceled {
					t.Fatal("uncanceled path")
				}
				return nil, wait.Err()
			}
		}
		result, err := other.returnKey(ctx, b, a, paths, true)
		if mode == "missing" || mode == "invalid" || mode == "mismatch" {
			requireOK(t, err)
			result, err = n.returnKey(ctx, a, b, paths, false)
		}
		if result != [32]byte{} || err == nil || count > 6 {
			t.Fatal(mode, "unexpected result", count, err)
		}
	}
}
