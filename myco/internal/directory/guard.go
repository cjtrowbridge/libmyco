// Select an initial ordered guard sample from a live, verified snapshot.
// Preserve sampled identities during refresh. Never dial or promote a guard.
package directory

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"math/big"
	"strconv"
	"strings"
	"time"
)

const initialSample = 20

var ErrGuards = errors.New("directory: no usable guard sample")

type guardWeights struct {
	single, dual uint64
	middle       [4]uint64
	present      byte
}

func bandwidthValue(line string) (uint32, bool) {
	first, rest, _ := strings.Cut(line, " ")
	raw, ok := strings.CutPrefix(first, "Bandwidth=")
	value, err := strconv.ParseUint(raw, 10, 32)
	if !ok || err != nil || strings.Contains(rest, "Bandwidth=") || strings.Contains(rest, "GuardFraction=") {
		return 0, false
	}
	return uint32(value), true
}

// A missing footer weight line leaves the snapshot inspectable but unusable
// for sampling. Support the default 10000 weight scale only.
func readWeights(doc []byte) (guardWeights, error) {
	var w guardWeights
	var footer, found, scale bool
	for raw := range bytes.Lines(doc) {
		if bytes.HasPrefix(raw, []byte("params ")) {
			for param := range strings.SplitSeq(strings.TrimSpace(string(raw)), " ") {
				if strings.HasPrefix(param, "bwweightscale=") {
					if scale || param != "bwweightscale=10000" {
						return guardWeights{}, ErrFormat
					}
					scale = true
				}
			}
		}
		if bytes.Equal(raw, []byte("directory-footer\n")) {
			footer = true
		}
		data, ok := bytes.CutPrefix(raw, []byte("bandwidth-weights "))
		if !ok {
			continue
		}
		if !footer || found {
			return guardWeights{}, ErrFormat
		}
		found = true
		fields := strings.TrimSuffix(string(data), "\n")
		var single, dual bool
		for field := range strings.SplitSeq(fields, " ") {
			key, raw, _ := strings.Cut(field, "=")
			value, err := strconv.ParseUint(raw, 10, 16)
			if err != nil || value > 10000 || key == "Wgg" && single || key == "Wgd" && dual {
				return guardWeights{}, ErrFormat
			}
			for i, name := range [...]string{"Wmm", "Wmg", "Wme", "Wmd"} {
				if key == name {
					if w.present&(1<<i) != 0 {
						return guardWeights{}, ErrFormat
					}
					w.middle[i] = value
					w.present |= 1 << i
				}
			}
			switch key {
			case "Wgg":
				w.single = value
				single = true
			case "Wgd":
				w.dual = value
				dual = true
			}
		}
		if !single || !dual {
			return guardWeights{}, ErrFormat
		}
	}
	return w, nil
}

func (w guardWeights) weight(r Relay) uint64 {
	if !r.GuardFlags() {
		return 0
	}
	if r.Exit && !r.BadExit {
		return w.dual * uint64(r.Bandwidth)
	}
	return w.single * uint64(r.Bandwidth)
}

// GuardSample is ordered by draw, independent of changing relay addresses.
// Reuse across updates. Never redraw on transient lack of connectivity.
type GuardSample [][20]byte

func (s Snapshot) InitialGuards(now time.Time) (GuardSample, error) {
	return s.sample(now, rand.Reader)
}

func (s Snapshot) sample(now time.Time, random io.Reader) (GuardSample, error) {
	if now.Before(s.ValidAfter) || !now.Before(s.ValidUntil) {
		return nil, ErrTime
	}
	weights := make([]uint64, len(s.Relays))
	// 20,000 entries times uint32 bandwidth times 10,000 fits uint64.
	var total uint64
	for i, r := range s.Relays {
		weights[i] = s.weights.weight(r)
		total += weights[i]
	}
	if total == 0 {
		return nil, ErrGuards
	}
	var result GuardSample
	for total > 0 && len(result) < initialSample {
		index, err := draw(random, weights, &total)
		if err != nil {
			return nil, err
		}
		result = append(result, s.Relays[index].Identity)
	}
	return result, nil
}

// Listed returns current snapshot indexes in sample order. A missing member
// stays in the original sample. No confirmed or live guard is implied.
func (s Snapshot) Listed(now time.Time, sample GuardSample) ([]int, error) {
	if now.Before(s.ValidAfter) || !now.Before(s.ValidUntil) {
		return nil, ErrTime
	}
	if len(sample) > initialSample {
		return nil, ErrGuards
	}
	seen := make(map[[20]byte]bool)
	var listed []int
	for _, id := range sample {
		if seen[id] {
			return nil, ErrGuards
		}
		seen[id] = true
		for index, r := range s.Relays {
			if id == r.Identity && s.weights.weight(r) > 0 {
				listed = append(listed, index)
				break
			}
		}
	}
	if len(listed) == 0 {
		return nil, ErrGuards
	}
	return listed, nil
}

// draw consumes one positive weight without replacement.
func draw(random io.Reader, weights []uint64, total *uint64) (int, error) {
	number, err := rand.Int(random, new(big.Int).SetUint64(*total))
	if err != nil {
		return -1, ErrGuards
	}
	ticket := number.Uint64()
	for i, weight := range weights {
		if ticket < weight {
			*total -= weight
			weights[i] = 0
			return i, nil
		}
		ticket -= weight
	}
	return -1, ErrGuards
}
