// Carry one short protocol session over an authenticated rendezvous.
// Accept only two fixed virtual ports with empty destinations.
package channel

import (
	"net"
	"time"
)

// This adapter is private to one short protocol session on an onion circuit.
// Data never passes through the underlying link without relay framing.
type shortStream struct {
	net.Conn
	circuit                 *Circuit
	tail                    []byte
	readCells, writtenCells int
	deadline                time.Time
}

func (s *shortStream) SetDeadline(when time.Time) error {
	if when.IsZero() || when.After(s.deadline) {
		when = s.deadline
	}
	return s.Conn.SetDeadline(when)
}

func (s *shortStream) Close() error {
	return s.circuit.link.Close()
}

func (s *shortStream) Write(data []byte) (int, error) {
	s.writtenCells += (len(data) + 497) / 498
	if s.writtenCells >= 50 {
		return 0, ErrLink
	}
	err := s.circuit.writeData(1, data)
	if err != nil {
		return 0, err
	}
	return len(data), nil
}

func (s *shortStream) Read(dst []byte) (int, error) {
	if len(s.tail) == 0 {
		s.readCells++
		if s.readCells >= 50 {
			return 0, ErrLink
		}
		c := s.circuit
		cmd, id, part, err := receiveRelay(c.link.conn, c.id, c.layers)
		if err != nil || cmd != 2 || id != 1 || len(part) == 0 {
			return 0, ErrLink
		}
		s.tail = part
	}
	n := copy(dst, s.tail)
	s.tail = s.tail[n:]
	return n, nil
}

func (c *Circuit) openPort(server bool, port string) error {
	if port != blockPort && port != chatPort {
		return ErrLink
	}
	conn := c.link.conn
	if server {
		cmd, id, data, err := receiveRelay(conn, c.id, c.layers)
		if err != nil || id != 1 || cmd != 1 || string(data) != port {
			return ErrLink
		}
		return sendRelay(conn, c.id, c.layers, 1, 4, nil)
	}
	err := sendRelay(conn, c.id, c.layers, 1, 1, []byte(port))
	if err != nil {
		return err
	}
	cmd, id, _, err := receiveRelay(conn, c.id, c.layers)
	if err != nil || cmd != 4 || id != 1 {
		return ErrLink
	}
	return nil
}
