// Validate TCP relay packet boundaries and mutual consent with local pipes.
// Check an independently generated PyNaCl handshake before round trips.
package tox

import (
	"bytes"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"time"
)

func series(start byte) [32]byte {
	var a [32]byte
	for i := range a {
		a[i] = start + byte(i)
	}
	return a
}

func TestINT002RelayVector(t *testing.T) {
	secret, relay, temp := series(0), series(32), series(64)
	base, nonce := series(96), series(120)
	raw := hello(secret, public(relay), temp, [24]byte(base[:]), [24]byte(nonce[:]), true)
	const want = "8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f78797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f21f68da733f3266ff9e0ef7d60dd87e5c6a3f78ad23fad374dd31715bcf8dcdbd097d38a64a34cb852e2d842455b4bcb652f5b66cfbfd7ef869b6fe49486a81f8ce56f171054106d"
	if hex.EncodeToString(raw) != want {
		t.Fatal("independent handshake mismatch")
	}
	var l link
	l.send = [24]byte(base[:])
	if l.accept(relay, public(secret), series(18), raw[32:]) != ErrRelay {
		t.Fatal("nonce collision")
	}
	raw[36] ^= 1
	if l.accept(relay, public(secret), series(18), raw[32:]) != ErrRelay {
		t.Fatal("corrupt hello")
	}
	n := [24]byte{22: 9, 23: 255}
	increment(&n)
	if n[22] != 10 || n[23] != 0 {
		t.Fatal("carry")
	}
}

func TestNET002RelayDenial(t *testing.T) {
	a, b := series(2), series(48)
	for _, peer := range [][32]byte{{}, public(a), public(b), {31: 128}} {
		_, _, err := Text.Start(a, public(b), peer)
		if err != ErrRelay {
			t.Fatal("key acceptance")
		}
	}
	for _, raw := range [][]byte{nil, {0, 0}, {0, 16}, {0, 50, 4}, {6, 0}} {
		_, err := ReadFrame(bytes.NewReader(raw))
		if err != ErrRelay {
			t.Fatal("size")
		}
	}
	var l link
	var c Client
	_, err := c.Advance(a, nil)
	if err != ErrRelay {
		t.Fatal("short handshake")
	}
	_, err = c.Wrap(nil)
	if err != ErrRelay {
		t.Fatal("unconfirmed")
	}
	_, err = c.Unwrap(nil)
	if err != ErrRelay {
		t.Fatal("unconfirmed")
	}
	for i, plain := range [][]byte{{1, 0}, {2, 17}, {2, 16}, {1}} {
		c.stage = byte(i + 1)
		c.route = 16
		_, err = c.Advance(a, l.seal(plain))
		if err != ErrRelay {
			t.Fatal("unexpected assignment")
		}
	}
	c.stage = 3
	for _, raw := range [][]byte{nil, {0, 17}, {0, 17, 3}, {6}, {27}, {24}, {25}, {26}} {
		_, err = c.Wrap(raw)
		if err != ErrRelay {
			t.Fatal("packet")
		}
		_, err = c.Unwrap(raw)
		if err != ErrRelay {
			t.Fatal("malformed")
		}
	}
	c = Client{stage: 3, route: 16}
	l = link{}
	_, err = c.Unwrap(l.seal([]byte{16, 6, 9}))
	if err != ErrRelay {
		t.Fatal("out of band")
	}
	_, err = c.Unwrap(make([]byte, 19))
	if err != ErrRelay {
		t.Fatal("bad tag")
	}
	raw := make([]byte, 19)
	raw[1] = 17
	_, err = c.Unwrap(raw)
	if err != ErrRelay {
		t.Fatal("bad ciphertext")
	}
	var streams [2]io.ReadWriter
	if Text.Pair(streams, a, [2][32]byte{}) != ErrRelay {
		t.Fatal("same peer")
	}
}

func participant(conn net.Conn, i int, secret, relay, peer [32]byte, mode string) error {
	defer conn.Close()
	c, raw, err := Text.Start(secret, relay, peer)
	if err != nil {
		return err
	}
	if mode == "hello" {
		raw[100] ^= 1
	}
	if send(conn, raw) != nil {
		return ErrRelay
	}
	var reply [96]byte
	_, err = io.ReadFull(conn, reply[:])
	if err != nil {
		return err
	}
	raw, err = c.Advance(secret, reply[:])
	if err != nil {
		return err
	}
	if mode == "short" {
		return ErrRelay
	}
	if mode == "request" {
		raw[2] ^= 1
	}
	if send(conn, raw) != nil {
		return ErrRelay
	}
	for range 2 {
		frame, err := ReadFrame(conn)
		if err != nil {
			return err
		}
		_, err = c.Advance(secret, frame)
		if err != nil {
			return err
		}
	}
	for j, code := range []byte{24, 25, 26, 26, 27, 27, 27, 27} {
		data := make([]byte, []int{145, 161, 385, 385, 28, 28, 1400, 28}[j])
		data[0] = code
		if j%2 == i {
			if mode == "drop" {
				return ErrRelay
			}
			if mode == "order" {
				data[0] = 27
			}
			frame, err := c.Wrap(data)
			if err != nil {
				return err
			}
			if send(conn, frame) != nil {
				return ErrRelay
			}
		} else {
			frame, err := ReadFrame(conn)
			if err != nil {
				return err
			}
			plain, err := c.Unwrap(frame)
			if err != nil || !bytes.Equal(plain, data) {
				return ErrRelay
			}
		}
	}
	_, err = c.Wrap(make([]byte, 28))
	if err != ErrRelay {
		return ErrRelay
	}
	return nil
}

type interrupted struct {
	net.Conn
	count int
}

func (w *interrupted) Write(p []byte) (int, error) {
	w.count--
	if w.count == 0 {
		return 0, io.ErrClosedPipe
	}
	return w.Conn.Write(p)
}

func TestDSC003Pair(t *testing.T) {
	relay := series(128)
	keys := [2][32]byte{series(32), series(64)}
	peers := [2][32]byte{public(keys[0]), public(keys[1])}
	for _, mode := range []string{"success", "wrong", "hello", "short", "request", "stranger", "drop", "order", "response", "notify", "forward"} {
		var streams [2]io.ReadWriter
		done := make(chan error, 2)
		for i := range 2 {
			local, remote := net.Pipe()
			deadline := time.Now().Add(2 * time.Second)
			local.SetDeadline(deadline)
			remote.SetDeadline(deadline)
			streams[i] = local
			if i == 0 {
				count := map[string]int{"response": 1, "notify": 3, "forward": 4}[mode]
				streams[i] = &interrupted{local, count}
			}
			peer := peers[1-i]
			if mode == "stranger" {
				peer = public(series(3))
			}
			go func() {
				done <- participant(remote, i, keys[i], public(relay), peer, mode)
			}()
		}
		pins := peers
		if mode == "wrong" {
			pins[0] = public(series(5))
		}
		err := Text.Pair(streams, relay, pins)
		for _, s := range streams {
			s.(net.Conn).Close()
		}
		a, b := <-done, <-done
		if mode == "success" {
			if err != nil || a != nil || b != nil {
				t.Fatal(err, a, b)
			}
		} else if err != ErrRelay {
			t.Fatal(mode, err)
		}
	}
}

func TestNET002RelayCounts(t *testing.T) {
	for _, mode := range []Exchange{Text, File} {
		c := Client{stage: 3, mode: mode, route: 16}
		raw := make([]byte, 28)
		raw[0] = 27
		count := 4
		if mode == File {
			count = 5
		}
		for range count {
			packet, err := c.Wrap(raw)
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Unwrap(packet)
			if err != nil {
				t.Fatal(err)
			}
		}
		_, err := c.Wrap(raw)
		if err != ErrRelay {
			t.Fatal("excess frame")
		}
		_, err = c.Unwrap(nil)
		if err != ErrRelay {
			t.Fatal("excess receive")
		}
	}
}

func TestNET002ExcessRelayBudget(t *testing.T) {
	bad := Exchange(MaxChunks + 1)
	_, _, err := bad.Start(series(1), public(series(2)), public(series(3)))
	if err != ErrRelay || bad.Packets() != 0 || bad.Pair([2]io.ReadWriter{}, series(1), [2][32]byte{{1}, {2}}) != ErrRelay {
		t.Fatal("unbounded relay")
	}
}
