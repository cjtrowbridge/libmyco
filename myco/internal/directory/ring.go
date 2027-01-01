// Locate descriptor replicas for the default v3 daily rotation.
// Only signed directory data and already verified relay keys enter the ring.
package directory

import (
	"bytes"
	"crypto/sha3"
	"encoding/base64"
	"encoding/binary"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

type rotation struct {
	values [2][32]byte
	ready  bool
}

func readRotation(signed []byte) rotation {
	var r rotation
	var seen [2]bool
	var params, routers bool
	for line := range bytes.Lines(signed) {
		key, v, _ := bytes.Cut(bytes.TrimSuffix(line, []byte("\n")), []byte(" "))
		index := 0
		switch string(key) {
		case "r":
			routers = true
			continue
		case "params":
			if params || routers {
				return rotation{}
			}
			params = true
			used := map[string]bool{}
			for item := range strings.SplitSeq(string(v), " ") {
				if item == "hsdir-interval=1440" {
					item = "hsdir_interval=1440"
				}
				if used[item] {
					return rotation{}
				}
				used[item] = true
				if strings.HasPrefix(item, "hsdir") && item != "hsdir_interval=1440" && item != "hsdir_n_replicas=2" && item != "hsdir_spread_fetch=3" && item != "hsdir_spread_store=4" {
					return rotation{}
				}
			}
			continue
		case "shared-rand-current-value":
			index = 1
		case "shared-rand-previous-value":
		default:
			continue
		}
		count, value, _ := strings.Cut(string(v), " ")
		_, err := strconv.ParseUint(count, 10, 32)
		if routers || seen[index] || err != nil || len(value) != 44 {
			return rotation{}
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(value)
		if err != nil || len(raw) != 32 {
			return rotation{}
		}
		r.values[index] = [32]byte(raw)
		seen[index] = true
	}
	r.ready = seen[0] && seen[1]
	return r
}

// Periods returns both upload periods and the index of the client period.
func (s Snapshot) Periods(now time.Time) ([2]uint64, int, error) {
	if now.Before(s.ValidAfter) || !now.Before(s.ValidUntil) {
		return [2]uint64{}, 0, ErrTime
	}
	if !s.rotation.ready || s.FreshUntil.Sub(s.ValidAfter) != time.Hour || s.ValidAfter.Unix() < 86400 || s.ValidAfter.Unix()%3600 != 0 {
		return [2]uint64{}, 0, ErrFormat
	}
	day := uint64(s.ValidAfter.Unix() / 86400)
	return [2]uint64{day - 1, day}, s.ValidAfter.UTC().Hour() / 12, nil
}

type location struct {
	hash  [32]byte
	index int
}

func relayIndex(key, extra [32]byte, period uint64) [32]byte {
	buf := append([]byte("node-idx"), key[:]...)
	buf = append(buf, extra[:]...)
	buf = binary.BigEndian.AppendUint64(buf, period)
	buf = binary.BigEndian.AppendUint64(buf, 1440)
	return sha3.Sum256(buf)
}

// Directories returns indices into this snapshot, never dial targets.
// For downloads the caller must choose uniformly among these candidates.
func (s Snapshot) Directories(now time.Time, descriptors map[[32]byte][]byte, blinded [32]byte, period uint64, upload bool) ([]int, error) {
	periods, current, err := s.Periods(now)
	if err != nil {
		return nil, err
	}
	which := slices.Index(periods[:], period)
	if which < 0 || !upload && which != current || blinded == [32]byte{} {
		return nil, ErrFormat
	}
	width := 3
	if upload {
		width = 4
	}
	var ring []location
	remaining := 16 << 20
	for i, r := range s.Relays {
		if !r.HSDir {
			continue
		}
		raw := descriptors[r.Descriptor]
		remaining -= len(raw)
		if remaining < 0 || !supports(r.protocols, "HSDir", 2) {
			return nil, ErrFormat
		}
		k, err := s.Keys(i, raw, now)
		if err != nil {
			return nil, err
		}
		h := relayIndex(k.Ed25519, s.rotation.values[which], period)
		ring = append(ring, location{h, i})
	}
	if len(ring) < 2*width {
		return nil, ErrFormat
	}
	slices.SortFunc(ring, func(a, b location) int {
		return bytes.Compare(a.hash[:], b.hash[:])
	})
	for i := 1; i < len(ring); i++ {
		if ring[i].hash == ring[i-1].hash {
			return nil, ErrFormat
		}
	}
	var chosen []int
	for replica := 1; replica <= 2; replica++ {
		buf := append([]byte("store-at-idx"), blinded[:]...)
		buf = binary.BigEndian.AppendUint64(buf, uint64(replica))
		buf = binary.BigEndian.AppendUint64(buf, 1440)
		buf = binary.BigEndian.AppendUint64(buf, period)
		target := sha3.Sum256(buf)
		pos := sort.Search(len(ring), func(i int) bool {
			return bytes.Compare(ring[i].hash[:], target[:]) >= 0
		})
		for len(chosen) < replica*width {
			index := ring[pos%len(ring)].index
			pos++
			if !slices.Contains(chosen, index) {
				chosen = append(chosen, index)
			}
		}
	}
	return chosen, nil
}
