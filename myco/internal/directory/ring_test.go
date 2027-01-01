// Compare signed directory placement with independently computed hashlib results.
// Synthetic public keys are byte patterns for placement only.
package directory

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"
)

func randomLine(which string, b byte) string {
	return "shared-rand-" + which + "-value 8 " + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) + "\n"
}

func TestNET001Replicas(t *testing.T) {
	docs := map[[32]byte][]byte{}
	entries := randomLine("previous", 1) + randomLine("current", 2)
	old := sha256.Sum256([]byte(descriptor))
	for i := byte(1); i <= 10; i++ {
		key := encoded(bytes.Repeat([]byte{i}, 32))
		raw := []byte("onion-key\nntor-onion-key " + key + "\nid ed25519 " + key + "\n")
		hash := sha256.Sum256(raw)
		docs[hash] = raw
		entry := strings.Replace(reference(i), encoded(old[:]), encoded(hash[:]), 1)
		entries += strings.Replace(entry, "Stable Valid", "HSDir Stable Valid\npr HSDir=1-2", 1)
	}
	text := strings.Replace(body, "method 33", "method 37", 1)
	text = strings.Replace(text, "directory-footer", entries+reference(11)+"directory-footer", 1)
	root, key := newRSA(t), newRSA(t)
	id, cert := certificate(t, root, key, key, "SIGNATURE")
	s, err := Authenticate([]byte(text+sign(t, text, id, key)), []string{id}, map[string][]byte{id: cert}, start, Consensus{})
	if err != nil {
		t.Fatal(err)
	}
	periods, client, err := s.Periods(start)
	if err != nil || periods != [2]uint64{20817, 20818} || client != 1 {
		t.Fatal(periods, client, err)
	}
	blinded := [32]byte(bytes.Repeat([]byte{42}, 32))
	check := func(period uint64, upload bool, want ...int) {
		t.Helper()
		got, err := s.Directories(start, docs, blinded, period, upload)
		if !slices.Equal(got, want) || (err == nil) != (want != nil) {
			t.Fatal(got, err, want)
		}
	}
	check(20818, false, 7, 3, 0, 4, 2, 8)
	check(20818, true, 7, 3, 0, 2, 4, 8, 6, 1)
	check(20817, true, 6, 4, 3, 7, 8, 9, 1, 0)
	check(20817, false)
	check(20816, true)
	s.ValidAfter = start.Add(-time.Hour)
	s.FreshUntil = start
	check(20817, false, 6, 4, 3, 7, 8, 9)
	check(20818, false)
	_, err = s.Directories(s.ValidUntil, docs, blinded, 20817, false)
	if err != ErrTime {
		t.Fatal(err)
	}
	s.Relays[0].Descriptor = s.Relays[1].Descriptor
	check(20817, false)
	delete(docs, s.Relays[1].Descriptor)
	check(20817, false)
	s.Relays[0].protocols = "HSDir=1"
	check(20817, false)
	s.Relays = nil
	check(20817, false)
	s.FreshUntil = start.Add(time.Hour)
	check(20817, false)
}

func TestSEC001Rotation(t *testing.T) {
	prev := randomLine("previous", 1)
	current := randomLine("current", 2)
	for _, text := range []string{prev, current, "params hsdir_interval=1440 hsdir-interval=1440\n" + prev + current, prev + prev + current, "params hsdir-interval=720\n" + prev + current, "r x\n" + prev + current, prev + current + "params x=1\nparams x=2\n", prev + strings.Replace(current, " 8 ", " x ", 1), prev + strings.Replace(current, "=", "!", 1)} {
		if readRotation([]byte(text)).ready {
			t.Fatal(text)
		}
	}
	if !readRotation([]byte("params hsdir-interval=1440\n" + prev + current)).ready {
		t.Fatal("default profile")
	}
}
