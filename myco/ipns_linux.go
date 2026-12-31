// Encode the narrow IPNS v2 profile used by local publishers.
// Authenticate the exact signed DAG-CBOR bytes against the caller's expected name.
package myco

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"math/big"
	"time"
)

var (
	ErrRecord   = errors.New("myco: invalid or unsupported IPNS record")
	ErrExpired  = errors.New("myco: expired IPNS record")
	ErrRollback = errors.New("myco: older publication")
	ErrConflict = errors.New("myco: conflicting publication")
)

// Name returns a base36 CIDv1 libp2p-key name with an inline Ed25519 public key.
func (id AccountID) Name() string {
	return "k" + new(big.Int).SetBytes(append([]byte{1, 0x72, 0, 36, 8, 1, 18, 32}, id[:]...)).Text(36)
}

func nameKey(name string) (AccountID, error) {
	var id AccountID
	if len(name) < 2 || len(name) > 65 || name[0] != 'k' {
		return id, ErrRecord
	}
	n, ok := new(big.Int).SetString(name[1:], 36)
	if !ok || len(n.Bytes()) != 40 {
		return id, ErrRecord
	}
	copy(id[:], n.Bytes()[8:])
	if id.Name() != name {
		return AccountID{}, ErrRecord
	}
	return id, nil
}

// Record is a verified pointer. Sequence orders revisions of a single Name.
// Signature verification cannot establish that this is the newest one anywhere.
type Record struct {
	Name, Root string
	Sequence   uint64
	Expires    time.Time
}

const ipnsDomain = "ipns-signature:"
const recordLimit = 10 << 10

func protoBytes(dst []byte, tag byte, data []byte) []byte {
	dst = binary.AppendUvarint(append(dst, tag), uint64(len(data)))
	return append(dst, data...)
}

func protoTake(data []byte, tag byte) ([]byte, []byte) {
	if len(data) < 2 || data[0] != tag {
		return nil, nil
	}
	n, size := binary.Uvarint(data[1:])
	if size <= 0 || size > 1 && data[size] == 0 || n > uint64(len(data)-size-1) {
		return nil, nil
	}
	data = data[size+1:]
	return data[:n], data[n:]
}

func cborNumber(dst []byte, n uint64) []byte {
	switch {
	case n < 24:
		return append(dst, byte(n))
	case n < 1<<8:
		return append(dst, 24, byte(n))
	case n < 1<<16:
		return binary.BigEndian.AppendUint16(append(dst, 25), uint16(n))
	case n < 1<<32:
		return binary.BigEndian.AppendUint32(append(dst, 26), uint32(n))
	default:
		return binary.BigEndian.AppendUint64(append(dst, 27), n)
	}
}

func number(raw []byte) (uint64, []byte) {
	if len(raw) == 0 || raw[0] > 27 {
		return 0, nil
	}
	if raw[0] < 24 {
		return uint64(raw[0]), raw[1:]
	}
	size := 1 << (raw[0] - 24)
	if len(raw) <= size {
		return 0, nil
	}
	var n uint64
	for _, b := range raw[1 : 1+size] {
		n = n<<8 | uint64(b)
	}
	return n, raw[1+size:]
}

func (r Record) payload(ttl uint64) []byte {
	// Canonical key order. /ipfs/ plus the 59-byte CID is always 65 bytes.
	raw := cborNumber([]byte("\xa5\x63TTL"), ttl)
	raw = append(raw, "\x65Value\x58\x41/ipfs/"...)
	raw = append(raw, r.Root...)
	raw = append(raw, "\x68Sequence"...)
	raw = cborNumber(raw, r.Sequence)
	raw = append(raw, "\x68Validity"...)
	stamp := r.Expires.UTC().Format(time.RFC3339Nano)
	offset := len(raw)
	raw = cborNumber(raw, uint64(len(stamp)))
	raw[offset] |= 0x40
	raw = append(raw, stamp...)
	return append(raw, "\x6cValidityType\x00"...)
}

func (r Record) sign(key ed25519.PrivateKey) []byte {
	data := r.payload(uint64(5 * time.Minute))
	sig := ed25519.Sign(key, append([]byte(ipnsDomain), data...))
	return protoBytes(protoBytes(nil, 0x42, sig), 0x4a, data)
}

// VerifyRecord checks an Ed25519 v2-only record for a supported IPFS root.
// On ErrExpired it returns the authenticated archive metadata. A zero clock
// cannot establish freshness and is refused.
func VerifyRecord(name string, wire []byte, now time.Time) (Record, error) {
	id, err := nameKey(name)
	if err != nil || len(wire) > recordLimit || now.IsZero() {
		return Record{}, ErrRecord
	}
	sig, tail := protoTake(wire, 0x42)
	raw, extra := protoTake(tail, 0x4a)
	if len(raw) == 0 || len(extra) != 0 || !ed25519.Verify(id[:], append([]byte(ipnsDomain), raw...), sig) {
		return Record{}, ErrRecord
	}
	r, err := parsePayload(name, raw)
	if err != nil {
		return Record{}, err
	}
	if !now.Before(r.Expires) {
		return r, ErrExpired
	}
	return r, nil
}

func parsePayload(name string, raw []byte) (Record, error) {
	if !bytes.HasPrefix(raw, []byte("\xa5\x63TTL")) {
		return Record{}, ErrRecord
	}
	ttl, data := number(raw[5:])
	data, ok := bytes.CutPrefix(data, []byte("\x65Value\x58\x41/ipfs/"))
	if !ok || len(data) < 59 {
		return Record{}, ErrRecord
	}
	root := string(data[:59])
	_, err := parseID(root)
	data, ok = bytes.CutPrefix(data[59:], []byte("\x68Sequence"))
	if err != nil || !ok {
		return Record{}, ErrRecord
	}
	seq, data := number(data)
	data, ok = bytes.CutPrefix(data, []byte("\x68Validity"))
	if !ok || len(data) < 1 || data[0]>>5 != 2 {
		return Record{}, ErrRecord
	}
	size := int(data[0] & 31)
	data = data[1:]
	if size == 24 && len(data) > 0 {
		size = int(data[0])
		data = data[1:]
	}
	if size > len(data) {
		return Record{}, ErrRecord
	}
	expiry, err := time.Parse(time.RFC3339Nano, string(data[:size]))
	r := Record{name, root, seq, expiry}
	if err != nil || !bytes.Equal(raw, r.payload(ttl)) {
		return Record{}, ErrRecord
	}
	return r, nil
}
