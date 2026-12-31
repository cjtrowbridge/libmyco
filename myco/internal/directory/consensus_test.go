// Sign synthetic microdescriptor consensus envelopes with ephemeral test keys.
// The document never supplies the authority roster used for verification.
package directory

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"
)

const body = "network-status-version 3 microdesc\n" +
	"vote-status consensus\nconsensus-method 33\n" +
	"valid-after 2026-12-31 12:00:00\n" +
	"fresh-until 2026-12-31 13:00:00\n" +
	"valid-until 2026-12-31 15:00:00\n" +
	"voting-delay 300 300\nknown-flags Running Valid\n" +
	"directory-footer\n"

var start = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

func sign(t *testing.T, text, identity string, key *rsa.PrivateKey) string {
	t.Helper()
	digest := sha256.Sum256([]byte(text + "directory-signature "))
	signature, err := rsa.SignPKCS1v15(nil, key, 0, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha1.Sum(x509.MarshalPKCS1PublicKey(&key.PublicKey))
	header := fmt.Sprintf("directory-signature sha256 %s %X\n", identity, fingerprint)
	return header + string(pem.EncodeToMemory(&pem.Block{Type: "SIGNATURE", Bytes: signature}))
}

func TestSEC001Consensus(t *testing.T) {
	var roster []Authority
	var keys []*rsa.PrivateKey
	var sig []string
	for i := 1; i <= 4; i++ {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		id := fmt.Sprintf("%040X", i)
		roster = append(roster, Authority{id, &key.PublicKey, start.Add(-time.Hour), start.Add(24 * time.Hour)})
		keys = append(keys, key)
		sig = append(sig, sign(t, body, id, key))
	}
	valid := body + sig[0] + sig[1] + sig[2]
	current, err := Verify([]byte(valid), roster, start, Consensus{})
	if err != nil || !current.ValidAfter.Equal(start) || !current.FreshUntil.Equal(start.Add(time.Hour)) || !current.ValidUntil.Equal(start.Add(3*time.Hour)) {
		t.Fatal("live quorum rejected", err)
	}
	if current.Digest != sha256.Sum256([]byte(body+"directory-signature ")) {
		t.Fatal("incorrect signature boundary")
	}
	verify := func(label, doc string, pins []Authority, now time.Time, prev Consensus, want error) {
		t.Helper()
		got, err := Verify([]byte(doc), pins, now, prev)
		if err != want || (err != nil && got != (Consensus{})) {
			t.Errorf("%s: got %v, want %v", label, err, want)
		}
	}
	var empty Consensus
	verify("refresh due but live", valid, roster, current.FreshUntil, current, nil)
	verify("not yet live", valid, roster, start.Add(-1), empty, ErrTime)
	verify("expiry", valid, roster, current.ValidUntil, empty, ErrTime)
	verify("same body reordered", body+sig[2]+sig[1]+sig[0], roster, start, current, nil)
	later := current
	later.ValidAfter = start.Add(time.Hour)
	verify("rollback", valid, roster, current.FreshUntil, later, ErrRollback)
	other := strings.Replace(body, "Running", "Stable", 1)
	verify("altered", other+sig[0]+sig[1]+sig[2], roster, start, empty, ErrQuorum)
	conflict := other
	for i := range 3 {
		conflict += sign(t, other, roster[i].Identity, keys[i])
	}
	verify("conflict", conflict, roster, start, current, ErrRollback)
	verify("older checkpoint", valid, roster, start, Consensus{ValidAfter: start.Add(-time.Hour)}, nil)
	half := body + sig[0] + sig[1]
	verify("tie", half, roster, start, empty, ErrQuorum)
	verify("duplicate", half+sig[0], roster, start, empty, ErrQuorum)
	unknown := strings.Replace(sig[2], roster[2].Identity, strings.Repeat("F", 40), 1)
	verify("unknown", half+unknown, roster, start, empty, ErrQuorum)
	verify("duplicate unknown", half+unknown+unknown, roster, start, empty, ErrQuorum)
	verify("mismatched binding", half+strings.Replace(sig[2], roster[2].Identity, roster[3].Identity, 1), roster, start, empty, ErrQuorum)
	wrong := sign(t, other, roster[2].Identity, keys[2])
	verify("bad signature", half+wrong, roster, start, empty, ErrQuorum)
	verify("bad then good", half+wrong+sig[2], roster, start, empty, nil)
	unsupported := strings.Replace(sig[2], "sha256", "future", 1)
	verify("unsupported", half+unsupported, roster, start, empty, ErrQuorum)
	verify("ignore unsupported", valid+unsupported, roster, start, empty, nil)
	verify("implicit sha1", half+strings.Replace(sig[2], "sha256 ", "", 1), roster, start, empty, ErrQuorum)
	verify("empty roster", valid, nil, start, empty, ErrRoster)
	for _, tc := range []struct {
		label  string
		change func(*Authority)
		want   error
	}{
		{"expired certificate", func(a *Authority) {
			a.Expires = start
		}, ErrQuorum},
		{"future certificate", func(a *Authority) {
			a.Published = start.Add(time.Minute)
		}, ErrQuorum},
		{"aliased key", func(a *Authority) {
			a.SigningKey = roster[0].SigningKey
		}, ErrRoster},
		{"duplicate seat", func(a *Authority) {
			a.Identity = roster[0].Identity
		}, ErrRoster},
		{"missing certificate", func(a *Authority) {
			a.SigningKey = nil
		}, ErrRoster},
		{"invalid identity", func(a *Authority) {
			a.Identity = "missing"
		}, ErrRoster},
		{"invalid interval", func(a *Authority) {
			a.Expires = a.Published
		}, ErrRoster},
	} {
		pins := append([]Authority(nil), roster...)
		tc.change(&pins[2])
		verify(tc.label, valid, pins, start, empty, tc.want)
	}
	for label, bad := range map[string]string{
		"tab delimiter":     strings.Replace(valid, "valid-after ", "valid-after\t", 1),
		"no signatures":     body,
		"missing version":   valid[1:],
		"vote":              strings.Replace(valid, "vote-status consensus", "vote-status vote", 1),
		"wrong flavor":      strings.Replace(valid, " microdesc", "", 1),
		"duplicate version": body + "network-status-version 3 microdesc\n" + sig[0],
		"duplicate field":   strings.Replace(valid, "valid-after", "valid-after 2026-12-31 11:00:00\nvalid-after", 1),
		"bad date":          strings.Replace(valid, "2026-12-31", "2026-13-31", 1),
		"bad time order":    strings.Replace(valid, "13:00:00", "15:00:00", 1),
		"missing footer":    strings.Replace(valid, "directory-footer\n", "", 1),
		"bad footer":        strings.Replace(valid, "directory-footer", "directory-footer x", 1),
		"nul":               valid + "\x00",
		"crlf":              strings.ReplaceAll(valid, "\n", "\r\n"),
		"blank line":        body + "\n" + sig[0],
		"long line":         body + strings.Repeat("x", maxLine+1) + "\n" + sig[0],
		"oversize":          strings.Repeat("x", maxDocument+1),
		"too many":          valid + strings.Repeat(sig[0], maxSignatures),
		"truncated":         valid[:len(valid)-1],
		"unsigned tail":     valid + "more\n",
		"bad identity":      strings.Replace(valid, roster[0].Identity, strings.Repeat("Z", 40), 1),
		"wrong armor":       strings.Replace(valid, "BEGIN SIGNATURE", "BEGIN TEST", 1),
		"bad base64":        strings.Replace(valid, "BEGIN SIGNATURE-----\n", "BEGIN SIGNATURE-----\n!", 1),
	} {
		verify(label, bad, roster, start, empty, ErrFormat)
	}
}

// OpenSSL 3.5.10 fixture. Sign the SHA-256 digest through the marker space
// with pkeyutl and PKCS#1 padding. Only public data survives generation.
func TestSEC001IndependentSignature(t *testing.T) {
	const identity = "1111111111111111111111111111111111111111"
	const publicDER = "MIIBCgKCAQEAxkMdvUQsiphKvjCyn3jJukdWAMT9K+zTX821zIZQnYfKvX54vLBWPTkvQoTWtpuAgwLpX3Mptrxb65o7Q74DYqFuzSBs5NZn8Fcuxbc5TC1BtbKDg5FTodVxCrTqx8gOyFdhq3oVZ91QHBdw3qfw0HjwQCn0k7UpHgCD9L6b4kLPWTPrIrysMkUAQNWPM0RUsQRaOKU9ujJ+YUH5JnrXF+6iCnDhs662b3zttUJR/PPEB3gJqgU/d4vo+909z17DE+TeyaFTNqR58rTYC3YhRKVj1D/9eYOZc1g+5p//omFZRW2EZ4rBcL7HhztvsDOdNuVyuk9PVlJ6bYMzEiSxFwIDAQAB"
	const signed = "directory-signature sha256 " + identity + " 89F6B2A1246D57A6DE6010BEFE800764EB45302B\n" +
		"-----BEGIN SIGNATURE-----\n" +
		"Ucf18uZcyyNDEOcdJs0HXsf3b00y8iWJosgATGohXMIcHBDOTxkMdbSUnEmu0umAAKG+H0SDZj7m7dRQmIiDOJEeMJl756OuUSe/zHVdqeMoxXK4SCq+Hn4BoGvrA+gC14ojXuTfn4m/NfOtp8H2wzTbPQF0lz5IgziGRcJ2WY+3vNq0NqUKw9nxA1EB3pKJTDWxErHtBSAoIJ+BHA/vIPeW1lAMdL5YOzKTlp1yI7C2yZZFZoXYOmUIcwVPs4pYJvrjnYZm+2TD7TyYEikwu5zwGy11F7xKTz8p33RAZGiHVEIwj84uJ9i7wpkdNhhjDuMag06NIqTq+nwH4C23lA==\n" +
		"-----END SIGNATURE-----\n"
	der, err := base64.StdEncoding.DecodeString(publicDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.ParsePKCS1PublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	pins := []Authority{{identity, key, start, start.Add(24 * time.Hour)}}
	_, err = Verify([]byte(body+signed), pins, start, Consensus{})
	if err != nil {
		t.Fatal(err)
	}
}
