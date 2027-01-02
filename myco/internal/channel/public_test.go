//go:build torcheck

// Opt-in Tor Project connectivity check. Only the public test binary
// contains authority pins and a fixed read-only website request.
package channel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/directory"
)

var authorities = []string{
	"F533C81CEF0BC0267857C99B2F471ADF249FA232",
	"2F3DF9CA0E5D36F2685A2DA67184EB8DCB8CBA8C",
	"E8A9C45EDE6D711294FADF8E7951F4DE6CA56B58",
	"ED03BB616EB2F60BEC80151114BB25CEF515B226",
	"0232AF901C31A04EE9848595AF9BB7620D4C5B2E",
	"49015F787433103580E3B66A1707A00E60F2D15B",
	"23D15D965BC35114467363C165C4F724B64B4F66",
	"70849B868D606BAECFB6128C5E3D782029AA394F",
	"E30CF7B3DFA63FBDC5FC9E46EC75C543AB6D7403",
}

func collected(t *testing.T, name string, annotation string) []byte {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal("missing public directory input", name)
	}
	body, ok := bytes.CutPrefix(data, []byte("@type "+annotation+" 1.0\n"))
	if !ok {
		t.Fatal("wrong CollecTor annotation")
	}
	return body
}
func publicSnapshot(t *testing.T) directory.Snapshot {
	t.Helper()
	certs := make(map[string][]byte)
	for _, pin := range authorities {
		certs[pin] = collected(t, pin, "dir-key-certificate-3")
	}
	raw := collected(t, "consensus", "network-status-microdesc-consensus-3")
	s, err := directory.Authenticate(raw, authorities, certs, time.Now(), directory.Consensus{})
	if err != nil {
		t.Fatal("authentication", err)
	}
	t.Log("verified", len(s.Relays), "relays, method", s.Method)
	return s
}
func TestPublicSnapshot(t *testing.T) {
	s := publicSnapshot(t)
	docs := publicCache(t, s)
	_, _, err := s.Periods(time.Now())
	if err != nil {
		t.Fatal("periods", err)
	}
	_ = selectGuard(t, s, docs)
}

func publicCache(t *testing.T, s directory.Snapshot) map[[32]byte][]byte {
	f, err := os.Open("cache")
	if err != nil {
		t.Fatal("no descriptor cache")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 32<<20+1))
	if err != nil || len(data) > 32<<20 {
		t.Fatal("cache size")
	}
	candidates := make(map[[32]byte][]byte)
	for raw := range bytes.SplitSeq(data, []byte("@type microdescriptor 1.0\n")) {
		candidates[sha256.Sum256(raw)] = raw
	}
	docs := make(map[[32]byte][]byte)
	missing := 0
	now := time.Now()
	for index, r := range s.Relays {
		raw := candidates[r.Descriptor]
		if len(raw) > 0 {
			_, err := s.Keys(index, raw, now)
			if err != nil {
				t.Fatal("descriptor verification", err)
			}
			docs[r.Descriptor] = raw
		} else if r.HSDir {
			missing++
		}
	}
	t.Log("verified descriptors", len(docs), "missing onion directories", missing)
	return docs
}

func selectGuard(t *testing.T, s directory.Snapshot, docs map[[32]byte][]byte) int {
	now := time.Now()
	sample, err := s.InitialGuards(now)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := s.Listed(now, sample)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range listed {
		hop, err := s.GuardHop(now, i, docs)
		if err == nil && publicIP(hop.Endpoint.Addr()) {
			return i
		}
	}
	t.Fatal("no authenticated guard in sample")
	return -1
}

func TestPublicCache(t *testing.T) {
	if os.Getenv("MYCO_PUBLIC_CHECK") != "tor-project" {
		t.Skip("requires explicit public check")
	}
	s := publicSnapshot(t)
	docs := publicCache(t, s)
	index := selectGuard(t, s, docs)
	hop, err := s.GuardHop(time.Now(), index, docs)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithDeadline(t.Context(), s.ValidUntil)
	defer cancel()
	guard := directory.GuardSample{hop.Identity}
	var pending, mirrors []int
	for i, r := range s.Relays {
		if docs[r.Descriptor] == nil && !r.NoEdConsensus {
			pending = append(pending, i)
		} else if i != index && r.V2Dir && r.GuardFlags() && docs[r.Descriptor] != nil {
			mirrors = append(mirrors, i)
		}
	}
	shuffle(t, mirrors)
	shuffle(t, pending)
	remaining := len(pending)
	attempts, failures := 0, 0
	for _, mirror := range mirrors {
		if len(pending) == 0 || failures >= 6 || attempts >= 96 || ctx.Err() != nil {
			break
		}
		page := pending[:min(128, len(pending))]
		path, err := s.PathTo(time.Now(), guard, index, mirror, docs)
		if err != nil {
			continue
		}
		if attempts > 0 {
			time.Sleep(time.Second)
		}
		attempts++
		d := net.Dialer{Timeout: 10 * time.Second}
		conn, err := d.DialContext(ctx, "tcp4", hop.Endpoint.String())
		if err != nil {
			t.Fatal("guard TCP unavailable")
		}
		c, err := Build(ctx, conn, path)
		if err != nil {
			failures++
			t.Log("circuit unavailable")
			continue
		}
		reply, err := checkPage(ctx, c, s, page)
		if err != nil {
			failures++
			t.Log("directory page", err)
			shuffle(t, pending)
			continue
		}
		savePage(t, reply)
		pending = pending[len(page):]
		if attempts%10 == 0 {
			t.Log("remaining", len(pending))
		}
	}
	t.Log("cached", remaining-len(pending), "in", attempts, "attempts")
	if len(pending) > 0 {
		t.Fatal("incomplete directory")
	}
}

func shuffle(t *testing.T, ids []int) {
	for i := len(ids) - 1; i > 0; i-- {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			t.Fatal(err)
		}
		j := int(n.Int64())
		ids[i], ids[j] = ids[j], ids[i]
	}
}

func savePage(t *testing.T, docs map[[32]byte][]byte) {
	var page bytes.Buffer
	for _, raw := range docs {
		page.WriteString("@type microdescriptor 1.0\n")
		page.Write(raw)
	}
	f, err := os.OpenFile("cache", os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.Write(page.Bytes())
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		t.Fatal("cache write")
	}
}

func checkPage(ctx context.Context, c *Circuit, s directory.Snapshot, page []int) (map[[32]byte][]byte, error) {
	defer c.Close()
	ids := make([]string, len(page))
	for i, idx := range page {
		digest := s.Relays[idx].Descriptor
		ids[i] = base64.RawStdEncoding.EncodeToString(digest[:])
	}
	request := []byte("GET /tor/micro/d/" + strings.Join(ids, "-") + " HTTP/1.0\r\n\r\n")
	var docs map[[32]byte][]byte
	err := c.once(ctx, func() error {
		err := c.beginDirectory(request)
		if err != nil {
			return errors.New("directory stream refused")
		}
		response, err := c.receiveBody(256<<10, 600)
		if err != nil {
			return errors.New("directory stream incomplete")
		}
		raw, err := boundedResponse(response, 256<<10)
		if err != nil {
			return errors.New("directory HTTP failed")
		}
		d := DescriptorSync{snapshot: s}
		docs, err = d.verify(page, raw)
		return err
	})
	return docs, err
}

const site = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"

func TestPublicTor(t *testing.T) {
	if os.Getenv("MYCO_PUBLIC_CHECK") != "tor-project" {
		t.Skip("requires explicit public check")
	}
	decoded, err := base32.StdEncoding.DecodeString(strings.ToUpper(strings.TrimSuffix(site, ".onion")))
	if err != nil || len(decoded) != 35 || decoded[34] != 3 {
		t.Fatal("invalid site")
	}
	s := publicSnapshot(t)
	docs := publicCache(t, s)
	guard := selectGuard(t, s, docs)
	hop, err := s.GuardHop(time.Now(), guard, docs)
	if err != nil {
		t.Fatal(err)
	}
	var owner Owner
	epoch := owner.Install(s, directory.GuardSample{hop.Identity})
	defer owner.Retire()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	count := 0
	open := func(ctx context.Context, i int) (net.Conn, error) {
		count++
		if i != guard || count > 3 || !publicIP(hop.Endpoint.Addr()) || !time.Now().Before(s.ValidUntil) {
			return nil, ErrLink
		}
		d := net.Dialer{Timeout: 10 * time.Second}
		conn, err := d.DialContext(ctx, "tcp4", hop.Endpoint.String())
		if err != nil {
			return nil, ErrLink
		}
		return conn, nil
	}
	c, sub, err := owner.Connect(ctx, epoch, docs, [32]byte(decoded), new(Contact), open)
	if err != nil {
		t.Fatal("onion connection failed after guard opens", count, err)
	}
	defer c.Close()
	if c.role != 37 || len(c.layers) != 4 || c.onion != sub || sub == [32]byte{} {
		t.Fatal("unbound meeting")
	}
	err = c.once(ctx, func() error {
		conn := c.link.conn
		err := sendRelay(conn, c.id, c.layers, 1, 1, []byte(":80\x00"))
		if err != nil {
			return err
		}
		cmd, id, data, err := receiveRelay(conn, c.id, c.layers)
		if err != nil || cmd != 4 || id != 1 || len(data) != 0 {
			return ErrLink
		}
		err = c.writeData(1, []byte("HEAD / HTTP/1.1\r\nHost: "+site+"\r\nConnection: close\r\n\r\n"))
		if err != nil {
			return err
		}
		var header []byte
		for range 20 {
			cmd, id, data, err = receiveRelay(conn, c.id, c.layers)
			if err != nil || cmd != 2 || id != 1 || len(header)+len(data) > 8192 {
				return ErrLink
			}
			header = append(header, data...)
			if bytes.Contains(header, []byte("\r\n\r\n")) {
				line, _, _ := bytes.Cut(header, []byte("\r\n"))
				parts := strings.SplitN(string(line), " ", 3)
				if len(parts) != 3 || (parts[0] != "HTTP/1.0" && parts[0] != "HTTP/1.1") || len(parts[1]) != 3 {
					return ErrLink
				}
				status, err := strconv.Atoi(parts[1])
				if err != nil || status < 200 || status >= 400 {
					return ErrLink
				}
				t.Log("Tor Project onion HTTP", status)
				return nil
			}
		}
		return ErrLink
	})
	if err != nil {
		t.Fatal("onion HEAD", err)
	}
}
