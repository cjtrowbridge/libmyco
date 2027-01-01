// Exchange an ordered subset of Tox encrypted data and Messenger packets.
// One outstanding lossless message per direction, no timers or transport.
package myco

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/nacl/secretbox"
)

const MaxText = 1372
const nonceLimit = 32768

var ErrMessage = errors.New("myco: invalid or unsupported Tox message")
var ErrPending = errors.New("myco: unacknowledged Tox packet")

type delivery struct {
	nonces, highest       uint32
	seen                  uint64
	sent, received, acked uint32
	offered, confirmed    bool
	pending               []byte
	indicators            bool
	online, typing        time.Time
}

type Outbound struct {
	Sequence uint32
	Packet   []byte
}

// ChatEvent has no text on acknowledgments or repeated delivery.
// Return Reply to the same session only. Never treat receipt as a read event.
type ChatEvent struct {
	Group        *Group
	Offer        *FileOffer
	File         *ReceivedFile
	Canceled     bool
	FileAccepted bool
	Text         string
	Reply        []byte
}

type Delivery byte

const (
	Failed Delivery = iota
	Accepted
	Acknowledged
)

func packetNonce(base [24]byte, offset uint32) [24]byte {
	carry := offset
	for i := 23; i >= 0 && carry > 0; i-- {
		carry += uint32(base[i])
		base[i] = byte(carry)
		carry >>= 8
	}
	return base
}

func (s *session) encrypt(data []byte, seq uint32) []byte {
	n := packetNonce(s.send, s.nonces)
	s.nonces++
	plain := binary.BigEndian.AppendUint32(nil, s.received)
	plain = binary.BigEndian.AppendUint32(plain, seq)
	plain = append(plain, data...)
	defer clear(plain)
	return secretbox.Seal([]byte{27, n[22], n[23]}, plain, &n, &s.shared)
}

func (s *session) decrypt(packet []byte) ([]byte, error) {
	if len(packet) < 28 || len(packet) > 1400 || packet[0] != 27 {
		return nil, ErrMessage
	}
	offset := uint32(binary.BigEndian.Uint16(packet[1:]) - binary.BigEndian.Uint16(s.receive[22:]))
	if offset >= nonceLimit || offset <= s.highest && (s.highest-offset >= 64 || s.seen&(uint64(1)<<(s.highest-offset)) != 0) {
		return nil, ErrMessage
	}
	n := packetNonce(s.receive, offset)
	data, ok := secretbox.Open(nil, packet[3:], &n, &s.shared)
	if !ok {
		return nil, ErrMessage
	}
	if offset > s.highest {
		s.seen <<= offset - s.highest
		s.highest = offset
	}
	s.seen |= uint64(1) << (s.highest - offset)
	return data, nil
}

func (h *ToxSession) data(ctx context.Context) (*session, error) {
	_, s, err := h.active(ctx)
	if err != nil {
		return nil, err
	}
	if s.relay != nil || s.stage != 27 || s.nonces >= nonceLimit {
		return nil, ErrSession
	}
	return s, nil
}

// Confirm sends a Tox packet request with no outstanding gaps. Send in both
// directions after Handshake and call Receive on the opposite side.
func (h *ToxSession) Confirm(ctx context.Context) ([]byte, error) {
	h.node.mu.Lock()
	defer h.node.mu.Unlock()
	s, err := h.data(ctx)
	if err != nil {
		return nil, err
	}
	s.offered = true
	return s.encrypt([]byte{1}, s.sent), nil
}

func (s *session) queue(data []byte) (Outbound, error) {
	if !s.confirmed || !s.offered {
		return Outbound{}, ErrSession
	}
	if s.pending != nil {
		return Outbound{}, ErrPending
	}
	s.pending = bytes.Clone(data)
	seq := s.sent
	s.sent++
	return Outbound{seq, s.encrypt(data, seq)}, nil
}

func validMessage(text []byte) bool {
	return len(text) > 0 && len(text) <= MaxText && utf8.Valid(text) && bytes.IndexByte(text, 0) < 0
}

func (h *ToxSession) SendText(ctx context.Context, text string) (Outbound, error) {
	if len(text) > MaxText || !validMessage([]byte(text)) {
		return Outbound{}, ErrMessage
	}
	h.node.mu.Lock()
	defer h.node.mu.Unlock()
	s, err := h.data(ctx)
	if err != nil {
		return Outbound{}, err
	}
	return s.queue(append([]byte{0x40}, text...))
}

// Retry re-encrypts the same logical packet with a fresh nonce. Never carry
// sequence numbers or unconfirmed messages over to a newly opened session.
func (h *ToxSession) Retry(ctx context.Context, sequence uint32) (Outbound, error) {
	h.node.mu.Lock()
	defer h.node.mu.Unlock()
	s, err := h.data(ctx)
	if err != nil {
		return Outbound{}, err
	}
	if s.pending == nil || sequence != s.acked {
		return Outbound{}, ErrMessage
	}
	return Outbound{sequence, s.encrypt(s.pending, sequence)}, nil
}

func (h *ToxSession) Delivery(ctx context.Context, sequence uint32) (Delivery, error) {
	h.node.mu.Lock()
	defer h.node.mu.Unlock()
	s, err := h.data(ctx)
	if err != nil {
		return Failed, err
	}
	if sequence >= s.sent {
		return Failed, ErrMessage
	}
	if sequence < s.acked {
		return Acknowledged, nil
	}
	return Accepted, nil
}

// Receive authenticates the packet before updating sequence or receipt state.
func (h *ToxSession) Receive(ctx context.Context, packet []byte) (ChatEvent, error) {
	h.node.mu.Lock()
	defer h.node.mu.Unlock()
	s, err := h.data(ctx)
	if err != nil {
		return ChatEvent{}, err
	}
	return s.receivePacket(packet)
}

func (s *session) receivePacket(packet []byte) (ChatEvent, error) {
	h := s.handle
	plain, err := s.decrypt(packet)
	if err != nil {
		return ChatEvent{}, err
	}
	defer clear(plain)
	ack := binary.BigEndian.Uint32(plain)
	seq := binary.BigEndian.Uint32(plain[4:])
	data := bytes.TrimLeft(plain[8:], "\x00")
	if len(data) == 0 || ack > s.sent {
		return ChatEvent{}, ErrMessage
	}
	var event ChatEvent
	if data[0] == 1 {
		if len(data) != 1 {
			return ChatEvent{}, ErrMessage
		}
		s.confirmed = true
	} else {
		if !s.confirmed || !s.offered || seq > s.received {
			return ChatEvent{}, ErrMessage
		}
		if seq == s.received {
			err = s.dispatch(data, &event)
			if err != nil {
				return ChatEvent{}, err
			}
			s.received++
		}
		event.Reply = s.encrypt([]byte{1}, s.sent)
	}
	if ack > s.acked {
		if s.file != nil && s.file.finished {
			s.releaseFile()
		}
		clear(s.pending)
		s.pending = nil
		s.acked = ack
	}
	if event.Canceled && len(s.pending) > 0 {
		h.node.chats[h.owner].endSession(h.peer)
	}
	return event, nil
}

func (s *session) dispatch(data []byte, event *ChatEvent) error {
	switch data[0] {
	case groupPacket:
		return s.groupText(data, event)
	case 0x50, 0x51, 0x52:
		return s.filePacket(data, event)
	case 0x40:
		if !validMessage(data[1:]) {
			return ErrMessage
		}
		event.Text = string(data[1:])
	case 0x18, 0x19, 0x33:
		return s.indicate(data, time.Now())
	default:
		return ErrMessage
	}
	return nil
}
