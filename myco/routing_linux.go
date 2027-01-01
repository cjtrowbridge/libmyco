// Encode terminal IPFS Kademlia queries for signed IPNS and provider lookup.
// This limited offline profile never opens a connection or returns IP routes.
package myco

import (
	"bytes"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"strings"
	"time"
)

var ErrRouting = errors.New("myco: invalid or unsupported routing message")
var ErrUnavailable = errors.New("myco: no eligible provider")

const putValue = 0
const valueQuery = 1
const addProvider = 2
const providerQuery = 3
const providerPort = 4001

func peerBytes(id AccountID) []byte {
	return append([]byte{0, 36, 8, 1, 18, 32}, id[:]...)
}

func valueKey(name string) ([]byte, error) {
	key, err := nameKey(name)
	if err != nil {
		return nil, ErrRouting
	}
	return append([]byte("/ipns/"), peerBytes(key)...), nil
}

func rootKey(cid string) ([]byte, error) {
	raw, err := parseID(cid)
	if err != nil || raw[1] != directoryCodec {
		return nil, ErrRouting
	}
	return raw[2:], nil
}

func route(kind byte, key []byte) []byte {
	return protoBytes([]byte{8, kind}, 18, key)
}

func unframe(raw []byte) []byte {
	if len(raw) > MaxBlockFrame {
		return nil
	}
	n, w := binary.Uvarint(raw)
	if w <= 0 || w > 1 && raw[w-1] == 0 || n != uint64(len(raw)-w) {
		return nil
	}
	return raw[w:]
}

// ValueRequest requests the signed IPNS record for an independently known name.
func ValueRequest(name string) ([]byte, error) {
	key, err := valueKey(name)
	if err != nil {
		return nil, err
	}
	return framed(route(valueQuery, key)), nil
}

// ProviderRequest uses the multihash of a verified publication root.
func ProviderRequest(root string) ([]byte, error) {
	key, err := rootKey(root)
	if err != nil {
		return nil, err
	}
	return framed(route(providerQuery, key)), nil
}

func valueAnswer(key, signed []byte) []byte {
	return valueMessage(valueQuery, key, signed)
}

func valueMessage(kind byte, key, signed []byte) []byte {
	record := protoBytes(protoBytes(nil, 10, key), 18, signed)
	return framed(protoBytes(route(kind, key), 26, record))
}

// ReadValue verifies one answer. Never assume it represents global freshness.
func ReadValue(name string, response []byte) (Record, []byte, error) {
	return readValue(valueQuery, name, response)
}

func readValue(kind byte, name string, response []byte) (Record, []byte, error) {
	key, err := valueKey(name)
	if err != nil {
		return Record{}, nil, err
	}
	body, ok := bytes.CutPrefix(unframe(response), route(kind, key))
	rec, extra := protoTake(body, 26)
	k, tail := protoTake(rec, 10)
	signed, rest := protoTake(tail, 18)
	if !ok || len(extra)+len(rest) != 0 || !bytes.Equal(k, key) {
		return Record{}, nil, ErrRouting
	}
	r, err := VerifyRecord(name, signed, time.Now())
	if err != nil {
		return Record{}, nil, err
	}
	return r, bytes.Clone(signed), nil
}

// A single onion3 multiaddress carries 35 address bytes and a two-byte port.
func providerPeer(id AccountID, address string) []byte {
	raw, _ := base32.StdEncoding.DecodeString(strings.ToUpper(address[:56]))
	addr := binary.AppendUvarint(nil, 445)
	addr = append(addr, raw...)
	addr = binary.BigEndian.AppendUint16(addr, providerPort)
	return protoBytes(protoBytes(nil, 10, peerBytes(id)), 18, addr)
}

// Provider is an untrusted IPFS routing hint. Authenticate PeerID on use.
type Provider struct {
	PeerID, Onion string
}

func parseProvider(raw []byte) (Provider, error) {
	id, rest := protoTake(raw, 10)
	addr, tail := protoTake(rest, 18)
	if len(tail) != 0 || len(id) != 38 || len(addr) != 39 {
		return Provider{}, ErrRouting
	}
	key := AccountID(id[6:])
	onion := onionAddress([32]byte(addr[2:34]))
	if key == (AccountID{}) || [32]byte(addr[2:34]) == [32]byte{} || !bytes.Equal(raw, providerPeer(key, onion)) {
		return Provider{}, ErrRouting
	}
	return Provider{key.Name(), onion}, nil
}

// ReadProviders checks the echoed query and each supported onion address.
func ReadProviders(root string, response []byte) ([]Provider, error) {
	key, err := rootKey(root)
	if err != nil {
		return nil, err
	}
	tail, ok := bytes.CutPrefix(unframe(response), route(providerQuery, key))
	if !ok {
		return nil, ErrRouting
	}
	var out []Provider
	for len(tail) != 0 {
		raw, rest := protoTake(tail, 74)
		p, err := parseProvider(raw)
		if err != nil || len(out) >= 20 {
			return nil, ErrRouting
		}
		for _, other := range out {
			if p.PeerID == other.PeerID {
				return nil, ErrRouting
			}
		}
		out = append(out, p)
		tail = rest
	}
	if len(out) == 0 {
		return nil, ErrUnavailable
	}
	return out, nil
}

// FeedBlock identifies the RSS leaf of an independently verified UnixFS root.
func FeedBlock(root string, data []byte) (string, error) {
	if len(data) > 512 || blockID(directoryCodec, data) != root {
		return "", ErrBlock
	}
	_, tail := protoTake(data, 18)
	link, _ := protoTake(tail, 18)
	cid, fields := protoTake(link, 10)
	_, size := protoTake(fields, 18)
	if len(cid) != 36 || len(size) < 2 {
		return "", ErrBlock
	}
	n, w := binary.Uvarint(size[1:])
	id := "b" + cidEncoding.EncodeToString(cid)
	if w <= 0 || n > MaxBlockSize || cid[1] != rawCodec || !bytes.Equal(data, directoryBlock(id, int(n))) {
		return "", ErrBlock
	}
	return id, nil
}
