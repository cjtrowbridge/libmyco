// Independent fixed record signed by Python cryptography from seed 00..1f.
// Exercise the canonical field ordering, name binding and expiry boundaries.
package myco

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"testing"
	"time"
)

const vectorName = "k51qzi5uqu5dg9ufswxt229ntzdy7p4125xzv5rtyjso89ajdujg6csfxcj260"
const vectorWire = "QkDOtC3LFXZyWeEa8Tt5pg3C/TIyr5JvdSZwxcSrpJvN2ZkWeqjvkWR8939biha/PmaO+iKEbSwjy8Ey528HE0AFSo0BpWNUVEwbAAAARdlkuABlVmFsdWVYQS9pcGZzL2JhZmtyZWlmemp1dDN0ZTJuaHlla2tsc3MyN25oM2s3MnlzY283eTMya29hbzVlZWk2NndvZjM2bjVlaFNlcXVlbmNlAWhWYWxpZGl0eVQyMDMwLTAxLTAxVDAwOjAwOjAwWmxWYWxpZGl0eVR5cGUA"

func TestINT001Record(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	key := ed25519.NewKeyFromSeed(seed)
	name := AccountID(key[32:]).Name()
	wire, err := base64.StdEncoding.DecodeString(vectorWire)
	requireOK(t, err)
	expiry := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	r, err := VerifyRecord(vectorName, wire, expiry.Add(-1))
	requireOK(t, err)
	if name != vectorName || r.Root != helloCID || r.Sequence != 1 || !bytes.Equal(r.sign(key), wire) {
		t.Fatal("fixture mismatch")
	}
	archived, err := VerifyRecord(name, wire, expiry)
	if err != ErrExpired || archived != r {
		t.Fatal("lost archive")
	}
	for _, bad := range []string{"", "k!", "k1", "k0" + name[1:], AccountID{}.Name()} {
		_, err = VerifyRecord(bad, wire, expiry.Add(-1))
		if err != ErrRecord {
			t.Fatal("wrong name accepted")
		}
	}
	for i := range wire {
		wire[i] ^= 1
		_, err = VerifyRecord(name, wire, expiry.Add(-1))
		if err != ErrRecord {
			t.Fatal("accepted altered byte", i)
		}
		wire[i] ^= 1
	}
	for _, bad := range [][]byte{nil, make([]byte, recordLimit+1), {66, 128}, {66, 128, 0}, append(wire, 0)} {
		_, err = VerifyRecord(name, bad, expiry)
		if err != ErrRecord {
			t.Fatal("bad framing")
		}
	}
	raw := r.payload(0)
	for i := range raw {
		_, err = parsePayload(name, raw[:i])
		if err != ErrRecord {
			t.Fatal("accepted truncated cbor", i)
		}
	}
	for _, n := range []uint64{1, 24, 255, 256, 65536, 1 << 33, ^uint64(0)} {
		r.Sequence = n
		r.Expires = expiry.Add(123456789)
		got, err := VerifyRecord(name, r.sign(key), expiry)
		requireOK(t, err)
		if got != r {
			t.Fatal("integer or timestamp lost")
		}
	}
	_, err = VerifyRecord(name, protoBytes(protoBytes(nil, 66, ed25519.Sign(key, []byte(ipnsDomain+"x"))), 74, []byte("x")), expiry)
	if err != ErrRecord {
		t.Fatal("signed garbage accepted")
	}
	for _, bad := range [][]byte{{0xff}, {25, 0}} {
		_, tail := number(bad)
		if tail != nil {
			t.Fatal("invalid integer")
		}
	}
}
