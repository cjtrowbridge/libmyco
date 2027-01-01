// Extract modern circuit and identity keys from a referenced microdescriptor.
// Port summaries are remote hints only and cannot authorize connections.
package directory

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"strconv"
	"strings"
	"time"
)

// Keys are advertised values. A peer must still demonstrate possession.
type Keys struct {
	ports             portHints
	Ntor, Ed25519     [32]byte
	Family, FamilyIDs []string
}

// GuardFlags is only the preliminary flag filter for general-purpose guards.
// It neither samples guards nor authorizes a connection.
func (r Relay) GuardFlags() bool {
	return r.Guard && r.Fast && r.Stable && r.V2Dir && !r.NoEdConsensus && !r.MiddleOnly
}

// Keys binds a supplied descriptor to one position in a live snapshot.
func (s Snapshot) Keys(index int, raw []byte, now time.Time) (Keys, error) {
	if now.Before(s.ValidAfter) || !now.Before(s.ValidUntil) {
		return Keys{}, ErrTime
	}
	if index < 0 || index >= len(s.Relays) {
		return Keys{}, ErrFormat
	}
	r := s.Relays[index]
	if r.NoEdConsensus || !r.Matches(raw) {
		return Keys{}, ErrFormat
	}
	return extractKeys(raw, s.Method, r.Identity)
}

func publicKey(dst *[32]byte, field string) bool {
	return decodeID(dst[:], field) && *dst != [32]byte{}
}

func family(value string) []string {
	var ids []string
	for id := range strings.SplitSeq(value, " ") {
		if len(id) == 0 || len(id) > 256 || len(ids) >= 512 || len(ids) > 0 && id <= ids[len(ids)-1] {
			return nil
		}
		ids = append(ids, id)
	}
	return ids
}

type portHints struct{ block, chat bool }

func policy(value string) (portHints, bool) {
	action, ports, _ := strings.Cut(value, " ")
	if action != "accept" && action != "reject" {
		return portHints{}, false
	}
	var hints portHints
	var previous uint64
	for span := range strings.SplitSeq(ports, ",") {
		a, b, pair := strings.Cut(span, "-")
		start, err := strconv.ParseUint(a, 10, 16)
		if err != nil || start <= previous {
			return portHints{}, false
		}
		previous = start
		if pair {
			end, err := strconv.ParseUint(b, 10, 16)
			if err != nil || end <= start {
				return portHints{}, false
			}
			previous = end
		}
		hints.block = hints.block || start <= 4001 && previous >= 4001
		hints.chat = hints.chat || start <= 33445 && previous >= 33445
	}
	if action == "reject" {
		hints.block = !hints.block
		hints.chat = !hints.chat
	}
	return hints, true
}

// Obsolete TAP material is checked for framing and discarded. No TAP key
// is returned or used. Modern authorities may include a shared dummy value.
func afterIntro(raw []byte, method int) []byte {
	rest, ok := bytes.CutPrefix(raw, []byte("onion-key\n"))
	if !ok || method < 33 || method > 38 || raw[len(raw)-1] != '\n' {
		return nil
	}
	if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
		if method == 36 || method == 37 {
			return rest
		}
		return nil
	}
	der, tail := readObject(rest, "RSA PUBLIC KEY")
	key, err := x509.ParsePKCS1PublicKey(der)
	if method == 37 || err != nil || key.N.BitLen() != 1024 || key.E != 65537 || !bytes.Equal(rest[:len(rest)-len(tail)], pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der})) {
		return nil
	}
	return tail
}

func extractKeys(raw []byte, method int, identity [20]byte) (Keys, error) {
	rest := afterIntro(raw, method)
	var keys Keys
	last := 0
	types := make(map[string]bool)
	for line := range bytes.Lines(rest) {
		if len(line) > maxLine || len(line) < 2 {
			return Keys{}, ErrFormat
		}
		for _, c := range line[:len(line)-1] {
			if c < 32 || c > 126 {
				return Keys{}, ErrFormat
			}
		}
		field, value, _ := strings.Cut(string(line[:len(line)-1]), " ")
		switch field {
		case "ntor-onion-key":
			if last != 0 || !publicKey(&keys.Ntor, value) {
				return Keys{}, ErrFormat
			}
			last = 1
		case "family":
			keys.Family = family(value)
			if last != 1 || method > 36 || keys.Family == nil {
				return Keys{}, ErrFormat
			}
			last = 2
		case "family-ids":
			keys.FamilyIDs = family(value)
			if last < 1 || last > 2 || method < 35 || keys.FamilyIDs == nil {
				return Keys{}, ErrFormat
			}
			last = 3
		case "p", "p6":
			rank := 4
			if field == "p6" {
				rank = 5
			}
			hints, ok := policy(value)
			if field == "p" {
				keys.ports = hints
			}
			if last < 1 || last >= rank || !ok {
				return Keys{}, ErrFormat
			}
			last = rank
		case "id":
			kind, key, _ := strings.Cut(value, " ")
			if last < 1 || kind == "" || key == "" || types[kind] || len(types) >= 16 {
				return Keys{}, ErrFormat
			}
			types[kind] = true
			last = 6
			switch kind {
			case "ed25519":
				if !publicKey(&keys.Ed25519, key) {
					return Keys{}, ErrFormat
				}
			case "rsa1024":
				var digest [20]byte
				if !decodeID(digest[:], key) || digest != identity {
					return Keys{}, ErrFormat
				}
			}
		default:
			return Keys{}, ErrFormat
		}
	}
	if !types["ed25519"] {
		return Keys{}, ErrFormat
	}
	return keys, nil
}
