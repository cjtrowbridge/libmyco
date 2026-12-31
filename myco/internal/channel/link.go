// Package channel negotiates client-only Tor link protocol 4 in isolation.
// Only a successful in-protocol identity check releases the TLS stream.
package channel

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"
)

var ErrLink = errors.New("channel: unauthenticated or malformed relay link")

const (
	versions  = 7
	netinfo   = 8
	padding   = 128
	certs     = 129
	challenge = 130
	maxBytes  = 64 << 10
)

// Open takes ownership of conn. The caller must provide a stream to the
// chosen guard and a separately authenticated Ed25519 identity. No dialing.
// On success the caller owns the negotiated stream and must close it.
func Open(ctx context.Context, conn net.Conn, addr netip.Addr, identity [32]byte) (*Link, error) {
	if !addr.Is4() || identity == [32]byte{} {
		conn.Close()
		return nil, ErrLink
	}
	deadline := time.Now().Add(15 * time.Second)
	err := conn.SetDeadline(deadline)
	if err != nil {
		conn.Close()
		return nil, ErrLink
	}
	stop := context.AfterFunc(ctx, func() {
		conn.Close()
	})
	// Tor authenticates the leaf through CERTS after TLS. A Web PKI name is
	// neither supplied nor expected. Exchange only VERSIONS before validation.
	client := tls.Client(conn, &tls.Config{
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		InsecureSkipVerify:     true,
	})
	err = client.HandshakeContext(ctx)
	if err == nil {
		leaf := client.ConnectionState().PeerCertificates[0].Raw
		err = negotiate(client, addr, identity, leaf)
	}
	stopped := stop()
	if err != nil || !stopped || ctx.Err() != nil || conn.SetDeadline(time.Time{}) != nil {
		conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrLink
	}
	return &Link{conn: client, identity: identity}, nil
}

// Fixed-length cells carry 509 bytes. VERSIONS initially uses a two-byte
// circuit ID. Subsequent cells must carry four zero circuit ID bytes.
func readCell(r io.Reader, first bool) (byte, []byte, error) {
	var header [7]byte
	width := 4
	if first {
		width = 2
	}
	_, err := io.ReadFull(r, header[:width+1])
	cmd := header[width]
	if err != nil || binary.BigEndian.Uint16(header[:]) != 0 || !first && binary.BigEndian.Uint16(header[2:]) != 0 || first && cmd != versions {
		return 0, nil, ErrLink
	}
	size := 509
	if cmd == versions || cmd >= 128 {
		_, err = io.ReadFull(r, header[width+1:width+3])
		size = int(binary.BigEndian.Uint16(header[width+1:]))
		if err != nil || size > 16<<10 {
			return 0, nil, ErrLink
		}
	}
	body := make([]byte, size)
	_, err = io.ReadFull(r, body)
	return cmd, body, err
}

func compatible(list []byte) bool {
	if len(list)%2 != 0 {
		return false
	}
	for len(list) > 0 {
		if binary.BigEndian.Uint16(list) == 4 {
			return true
		}
		list = list[2:]
	}
	return false
}

func validNetInfo(data []byte) bool {
	// Ignore addresses and clock information. Only validate their framing.
	data = data[4:]
	count := 1
	for i := 0; i < count; i++ {
		if len(data) < 2 || int(data[1])+2 > len(data) {
			return false
		}
		data = data[2+int(data[1]):]
		if i == 0 {
			count += int(data[0])
			data = data[1:]
		}
	}
	return true
}

func negotiate(stream io.ReadWriter, addr netip.Addr, identity [32]byte, leaf []byte) error {
	_, err := stream.Write([]byte{0, 0, versions, 0, 2, 0, 4})
	if err != nil {
		return ErrLink
	}
	reader := io.LimitReader(stream, maxBytes)
	_, list, err := readCell(reader, true)
	if err != nil || !compatible(list) {
		return ErrLink
	}
	next := byte(certs)
	for range 32 {
		cmd, data, err := readCell(reader, false)
		if err != nil {
			return ErrLink
		}
		if cmd == padding || cmd == versions {
			continue
		}
		if cmd != next {
			return ErrLink
		}
		switch cmd {
		case certs:
			if !authentic(data, identity, leaf, time.Now()) {
				return ErrLink
			}
			next = challenge
		case challenge:
			if len(data) < 34 || int(binary.BigEndian.Uint16(data[32:]))*2 > len(data)-34 {
				return ErrLink
			}
			next = netinfo
		case netinfo:
			if !validNetInfo(data) {
				return ErrLink
			}
			var reply [514]byte
			reply[4] = netinfo
			reply[9] = 4
			reply[10] = 4
			copy(reply[11:], addr.AsSlice())
			_, err = stream.Write(reply[:])
			return err
		}
	}
	return ErrLink
}
