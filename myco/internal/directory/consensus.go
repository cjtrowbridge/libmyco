// Package directory authenticates the envelope of a Tor v3 microdescriptor
// consensus offline. Only the internal signature check accepts preverified keys.
package directory

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

const (
	maxDocument   = 8 << 20
	maxLine       = 16 << 10
	maxSignatures = 32
	marker        = "directory-signature "
	layout        = "2006-01-02 15:04:05"
)

var (
	ErrRoster   = errors.New("directory: invalid trust roster")
	ErrFormat   = errors.New("directory: unsupported or malformed consensus")
	ErrTime     = errors.New("directory: consensus outside validity interval")
	ErrQuorum   = errors.New("directory: insufficient authenticated signers")
	ErrRollback = errors.New("directory: earlier or conflicting consensus")
)

// Authority is an independently authenticated identity and signing key.
// Identity is the uppercase hex fingerprint of the long-term identity key.
// Each authority occupies one seat even when its certificate has expired.
type Authority struct {
	Identity           string
	SigningKey         *rsa.PublicKey
	Published, Expires time.Time
}

// Consensus describes authenticated bytes only. Digest covers the signed
// prefix including the space after the first directory-signature keyword.
type Consensus struct {
	Method                             int
	ValidAfter, FreshUntil, ValidUntil time.Time
	Digest                             [sha256.Size]byte
}

// Verify checks SHA-256 signatures on an LF-delimited microdesc consensus.
// Supply the complete pinned roster and the last accepted result, or zero
// on first use. A failure never returns usable state. Callers must retain
// the previous result and separately enforce its expiry.
func Verify(data []byte, roster []Authority, now time.Time, previous Consensus) (Consensus, error) {
	if len(data) > maxDocument || bytes.ContainsAny(data, "\r\t\x00") {
		return Consensus{}, ErrFormat
	}
	pos := bytes.Index(data, []byte("\n"+marker))
	if pos < 0 {
		return Consensus{}, ErrFormat
	}
	c, err := parseTimes(data[:pos+1])
	if err != nil {
		return Consensus{}, err
	}
	if now.Before(c.ValidAfter) || !now.Before(c.ValidUntil) {
		return Consensus{}, ErrTime
	}
	c.Digest = sha256.Sum256(data[:pos+1+len(marker)])
	trusted, err := pins(roster, c.ValidAfter, now)
	if err != nil {
		return Consensus{}, err
	}
	tail := data[pos+1:]
	votes := 0
	for attempts := 0; len(tail) > 0; attempts++ {
		if attempts >= maxSignatures {
			return Consensus{}, ErrFormat
		}
		var s signature
		s, tail, err = nextSignature(tail)
		if err != nil {
			return Consensus{}, err
		}
		key := trusted[s.identity]
		if key == nil || s.algorithm != "sha256" {
			continue
		}
		// Tor uses SHA-1 here only as a key identifier. The signed document
		// digest is SHA-256. Tor netdocs omit the ASN.1 DigestInfo wrapper.
		digest := sha1.Sum(x509.MarshalPKCS1PublicKey(key))
		if s.key != digest || rsa.VerifyPKCS1v15(key, 0, c.Digest[:], s.bytes) != nil {
			continue
		}
		votes++
		delete(trusted, s.identity)
	}
	if votes <= len(roster)/2 {
		return Consensus{}, ErrQuorum
	}
	if c.ValidAfter.Before(previous.ValidAfter) || (c.ValidAfter.Equal(previous.ValidAfter) && c.Digest != previous.Digest) {
		return Consensus{}, ErrRollback
	}
	return c, nil
}

func validKey(k *rsa.PublicKey) bool {
	return k != nil && k.N != nil && k.N.Sign() > 0 && k.N.BitLen() >= 2048 && k.N.BitLen() <= 4096 && k.E == 65537
}

func pins(roster []Authority, epoch, now time.Time) (map[string]*rsa.PublicKey, error) {
	if len(roster) == 0 || len(roster) > maxSignatures {
		return nil, ErrRoster
	}
	seen := make(map[string]bool)
	keys := make(map[string]*rsa.PublicKey)
	for _, a := range roster {
		k := a.SigningKey
		_, duplicate := keys[a.Identity]
		if !Fingerprint(a.Identity) || duplicate {
			return nil, ErrRoster
		}
		keys[a.Identity] = nil
		if k == nil && a.Published.IsZero() && a.Expires.IsZero() {
			continue
		}
		if !validKey(k) || !a.Published.Before(a.Expires) {
			return nil, ErrRoster
		}
		// A duplicated key must not give one signer two votes.
		modulus := string(k.N.Bytes())
		if seen[modulus] {
			return nil, ErrRoster
		}
		seen[modulus] = true
		if !epoch.Before(a.Published) && now.Before(a.Expires) {
			keys[a.Identity] = k
		}
	}
	return keys, nil
}

// Fingerprint checks the canonical uppercase authority identity format.
func Fingerprint(s string) bool {
	if len(s) != 40 || s != strings.ToUpper(s) {
		return false
	}
	var raw [20]byte
	_, err := hex.Decode(raw[:], []byte(s))
	return err == nil
}

// parseTimes reads only envelope fields. Relay and authority sections remain
// opaque signed bytes until a separate semantic parser validates them.
func parseTimes(body []byte) (Consensus, error) {
	const first = "network-status-version 3 microdesc\nvote-status consensus\n"
	rest, ok := bytes.CutPrefix(body, []byte(first))
	if !ok {
		return Consensus{}, ErrFormat
	}
	var c Consensus
	fields := []string{"valid-after", "fresh-until", "valid-until", "directory-footer"}
	next := 0
	for len(rest) > 0 {
		var line []byte
		line, rest, _ = bytes.Cut(rest, []byte("\n"))
		if len(line) == 0 || len(line) > maxLine || line[0] <= ' ' {
			return Consensus{}, ErrFormat
		}
		name, value, _ := bytes.Cut(line, []byte(" "))
		switch string(name) {
		case "consensus-method":
			method, err := strconv.Atoi(string(value))
			if err != nil || method < 33 || method > 38 || next != 0 || c.Method != 0 || strconv.Itoa(method) != string(value) {
				return Consensus{}, ErrFormat
			}
			c.Method = method
		case "network-status-version", "vote-status", "directory-signature":
			return Consensus{}, ErrFormat
		case "valid-after", "fresh-until", "valid-until", "directory-footer":
			if c.Method == 0 || next >= len(fields) || string(name) != fields[next] {
				return Consensus{}, ErrFormat
			}
			if next == 3 {
				if string(line) != "directory-footer" {
					return Consensus{}, ErrFormat
				}
			} else {
				stamp, err := time.Parse(layout, string(value))
				if err != nil || stamp.Format(layout) != string(value) {
					return Consensus{}, ErrFormat
				}
				times := [3]*time.Time{&c.ValidAfter, &c.FreshUntil, &c.ValidUntil}
				*times[next] = stamp
			}
			next++
		}
	}
	if next != len(fields) || !c.ValidAfter.Before(c.FreshUntil) || !c.FreshUntil.Before(c.ValidUntil) {
		return Consensus{}, ErrFormat
	}
	return c, nil
}

type signature struct {
	algorithm, identity string
	key                 [20]byte
	bytes               []byte
}

// Consume exactly one object without scanning past malformed armor.
func nextSignature(data []byte) (signature, []byte, error) {
	var s signature
	line, rest, ok := bytes.Cut(data, []byte("\n"))
	if !ok || len(line) > 256 || !bytes.HasPrefix(line, []byte(marker)) {
		return s, nil, ErrFormat
	}
	fields := strings.Split(string(line[len(marker):]), " ")
	if len(fields) == 2 {
		fields = append([]string{"sha1"}, fields...)
	}
	if len(fields) != 3 || fields[0] == "" || !Fingerprint(fields[1]) || !Fingerprint(fields[2]) {
		return s, nil, ErrFormat
	}
	s.algorithm, s.identity = fields[0], fields[1]
	hex.Decode(s.key[:], []byte(fields[2]))
	rest, ok = bytes.CutPrefix(rest, []byte("-----BEGIN SIGNATURE-----\n"))
	if !ok {
		return s, nil, ErrFormat
	}
	encoded, tail, ok := bytes.Cut(rest, []byte("\n-----END SIGNATURE-----\n"))
	if !ok || len(encoded) == 0 || len(encoded) > 1024 {
		return s, nil, ErrFormat
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(string(encoded))
	if err != nil || len(raw) == 0 || len(raw) > 512 {
		return s, nil, ErrFormat
	}
	s.bytes = raw
	return s, tail, nil
}
