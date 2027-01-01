// Parse bounded IPv4 relay references only after verifying the same bytes.
// A reference is metadata, never a connection instruction or an exit grant.
package directory

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const maxRelays = 20000

type Relay struct {
	protocols                           string
	nickname                            string
	Bandwidth                           uint32
	Exit, BadExit, MiddleOnly           bool
	Identity                            [20]byte
	Endpoint                            netip.AddrPort
	Descriptor                          [32]byte
	Guard, Running, Valid, Stable, Fast bool
	V2Dir, HSDir, NoEdConsensus         bool
}

// Matches checks the digest of the exact microdescriptor bytes. It does
// not establish that the descriptor is usable for a particular circuit.
func (r Relay) Matches(raw []byte) bool {
	return len(raw) > 0 && len(raw) <= 64<<10 && sha256.Sum256(raw) == r.Descriptor
}

type Snapshot struct {
	weights  guardWeights
	rotation rotation
	Consensus
	Relays []Relay
}

// Authenticate accepts a separately configured list of authority fingerprints.
// A missing certificate still consumes a seat. Unlisted keys have no effect.
// Never mutate input concurrently with verification.
func Authenticate(doc []byte, trusted []string, certificates map[string][]byte, now time.Time, previous Consensus) (Snapshot, error) {
	if len(trusted) == 0 || len(trusted) > maxSignatures {
		return Snapshot{}, ErrRoster
	}
	roster := make([]Authority, len(trusted))
	for i, id := range trusted {
		cert, ok := certificates[id]
		if !ok {
			roster[i] = Authority{Identity: id}
			continue
		}
		a, err := certified(id, cert)
		if err != nil {
			return Snapshot{}, err
		}
		roster[i] = a
	}
	c, err := Verify(doc, roster, now, previous)
	if err != nil {
		return Snapshot{}, err
	}
	signed := doc[:bytes.Index(doc, []byte("\n"+marker))]
	weights, err := readWeights(signed)
	if err != nil {
		return Snapshot{}, err
	}
	relays, err := parseRelays(signed)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{weights, readRotation(signed), c, relays}, nil
}

func decodeID(out []byte, text string) bool {
	enc := base64.RawStdEncoding.Strict()
	if len(text) != enc.EncodedLen(len(out)) {
		return false
	}
	_, err := enc.Decode(out, []byte(text))
	return err == nil
}

func router(text string) (Relay, error) {
	fields := strings.Split(text, " ")
	var r Relay
	if len(fields) != 7 || len(fields[0]) == 0 || len(fields[0]) > 19 || !decodeID(r.Identity[:], fields[1]) {
		return Relay{}, ErrFormat
	}
	ip, err := netip.ParseAddr(fields[4])
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return Relay{}, ErrFormat
	}
	port, err := strconv.ParseUint(fields[5], 10, 16)
	if err != nil || port == 0 {
		return Relay{}, ErrFormat
	}
	_, err = strconv.ParseUint(fields[6], 10, 16)
	if err != nil {
		return Relay{}, ErrFormat
	}
	r.nickname = fields[0]
	r.Endpoint = netip.AddrPortFrom(ip, uint16(port))
	return r, nil
}

func parseRelays(data []byte) ([]Relay, error) {
	var relays []Relay
	var r *Relay
	var flags, digest, started, footer, bandwidth bool
	for line := range bytes.Lines(data) {
		key, value, _ := bytes.Cut(bytes.TrimSuffix(line, []byte("\n")), []byte(" "))
		switch string(key) {
		case "valid-until":
			started = true
		case "directory-footer":
			footer = true
			r = nil
		case "r":
			if !started || footer || len(relays) >= maxRelays || r != nil && (!flags || !digest) {
				return nil, ErrFormat
			}
			entry, err := router(string(value))
			if err != nil || r != nil && bytes.Compare(r.Identity[:], entry.Identity[:]) >= 0 {
				return nil, ErrFormat
			}
			relays = append(relays, entry)
			r = &relays[len(relays)-1]
			bandwidth = false
			flags = false
			digest = false
		case "m":
			if r == nil || digest || !decodeID(r.Descriptor[:], string(value)) {
				return nil, ErrFormat
			}
			digest = true
		case "pr":
			if r == nil || !flags || r.protocols != "" || len(value) == 0 {
				return nil, ErrFormat
			}
			r.protocols = string(value)
		case "w":
			if r == nil || bandwidth || !flags {
				return nil, ErrFormat
			}
			value, ok := bandwidthValue(string(value))
			if !ok {
				return nil, ErrFormat
			}
			r.Bandwidth = value
			bandwidth = true
		case "s":
			if r == nil || flags || len(value) == 0 {
				return nil, ErrFormat
			}
			for flag := range strings.SplitSeq(string(value), " ") {
				switch flag {
				case "Exit":
					r.Exit = true
				case "BadExit":
					r.BadExit = true
				case "MiddleOnly":
					r.MiddleOnly = true
				case "NoEdConsensus":
					r.NoEdConsensus = true
				case "HSDir":
					r.HSDir = true
				case "V2Dir":
					r.V2Dir = true
				case "Guard":
					r.Guard = true
				case "Running":
					r.Running = true
				case "Valid":
					r.Valid = true
				case "Stable":
					r.Stable = true
				case "Fast":
					r.Fast = true
				}
			}
			flags = true
		}
	}
	if len(relays) == 0 || !footer || !digest || !flags {
		return nil, ErrFormat
	}
	return relays, nil
}
