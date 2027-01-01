// One consented, in-memory Tox file transfer per confirmed session.
// The remote filename is a label only and can never select a filesystem path.
package myco

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxPrivateFile = 512 << 10
const fileBudget = 4 << 20
const fileChunk = 1371

var ErrTransfer = errors.New("myco: invalid or inactive file transfer")

type FileOffer struct {
	Name   string
	Size   int
	Digest [32]byte
	Number byte
}

type ReceivedFile struct {
	FileOffer
	Data []byte
}

type transfer struct {
	FileOffer
	sending, accepted, finished bool
	data                        []byte
	offset                      int
}

func fileLabel(label string) bool {
	if len(label) == 0 || len(label) > 255 || !utf8.ValidString(label) || strings.TrimSpace(label) != label || strings.HasPrefix(label, ".") || strings.ContainsAny(label, "/\\:") {
		return false
	}
	for _, r := range label {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func (s *session) releaseFile() {
	if s.file != nil {
		s.handle.node.fileBytes -= len(s.file.data)
		clear(s.file.data)
		s.file = nil
	}
}

// OfferFile copies a bounded sender buffer. Only metadata is sent until
// the recipient accepts. This profile uses SHA-256 as the Tox file ID.
func (h *ToxSession) OfferFile(ctx context.Context, label string, data []byte) (Outbound, error) {
	if reservedClip(label) && !validClip(label, data) {
		return Outbound{}, ErrClip
	}
	if !fileLabel(label) || len(data) > MaxPrivateFile {
		return Outbound{}, ErrTransfer
	}
	h.node.mu.Lock()
	defer h.node.mu.Unlock()
	s, err := h.data(ctx)
	if err != nil {
		return Outbound{}, err
	}
	err = s.reserveOffer(label, data)
	if err != nil {
		return Outbound{}, err
	}
	return s.sendOffer()
}

func (s *session) reserveOffer(label string, data []byte) error {
	h := s.handle
	if s.file != nil || s.nextFile >= 256 {
		return ErrTransfer
	}
	if h.node.fileBytes+len(data) > fileBudget {
		return ErrBudget
	}
	offer := FileOffer{label, len(data), sha256.Sum256(data), byte(s.nextFile)}
	s.file = &transfer{FileOffer: offer, sending: true, data: bytes.Clone(data)}
	h.node.fileBytes += len(data)
	return nil
}

func (s *session) sendOffer() (Outbound, error) {
	offer := s.file.FileOffer
	body := binary.BigEndian.AppendUint64([]byte{0x50, offer.Number, 0, 0, 0, 0}, uint64(offer.Size))
	body = append(body, offer.Digest[:]...)
	out, err := s.queue(append(body, offer.Name...))
	if err != nil {
		s.releaseFile()
		return Outbound{}, err
	}
	s.nextFile++
	return out, nil
}

// AcceptFile reserves at most limit bytes only for the displayed offer.
func (h *ToxSession) AcceptFile(ctx context.Context, offer FileOffer, limit int) (Outbound, error) {
	h.node.mu.Lock()
	defer h.node.mu.Unlock()
	s, err := h.data(ctx)
	if err != nil {
		return Outbound{}, err
	}
	return s.acceptFile(offer, limit)
}

func (s *session) acceptFile(offer FileOffer, limit int) (Outbound, error) {
	h := s.handle
	f := s.file
	if f == nil || f.sending || f.accepted || f.FileOffer != offer {
		return Outbound{}, ErrTransfer
	}
	if limit < f.Size || h.node.fileBytes+f.Size > fileBudget {
		return Outbound{}, ErrBudget
	}
	out, err := s.queue([]byte{0x51, 1, f.Number, 0})
	if err != nil {
		return Outbound{}, err
	}
	f.accepted = true
	f.data = make([]byte, f.Size)
	h.node.fileBytes += f.Size
	return out, nil
}

// NextFileChunk requires acceptance and a receipt for the previous packet.
// The final chunk remains retryable until its own receipt arrives.
func (h *ToxSession) NextFileChunk(ctx context.Context) (Outbound, bool, error) {
	h.node.mu.Lock()
	defer h.node.mu.Unlock()
	s, err := h.data(ctx)
	if err != nil {
		return Outbound{}, false, err
	}
	return s.nextChunk()
}

func (s *session) nextChunk() (Outbound, bool, error) {
	f := s.file
	if f == nil || !f.sending || !f.accepted || f.finished {
		return Outbound{}, false, ErrTransfer
	}
	end := min(f.Size, f.offset+fileChunk)
	body := append([]byte{0x52, f.Number}, f.data[f.offset:end]...)
	defer clear(body)
	out, err := s.queue(body)
	if err != nil {
		return Outbound{}, false, err
	}
	f.offset = end
	f.finished = end == f.Size
	return out, f.finished, nil
}

// CancelFile also declines an incoming offer. If another packet is still
// outstanding the entire session is retired to prevent a late retry.
func (h *ToxSession) CancelFile(ctx context.Context) (Outbound, error) {
	h.node.mu.Lock()
	defer h.node.mu.Unlock()
	s, err := h.data(ctx)
	if err != nil {
		return Outbound{}, err
	}
	return s.cancelFile()
}

func (s *session) cancelFile() (Outbound, error) {
	h := s.handle
	f := s.file
	if f == nil {
		return Outbound{}, ErrTransfer
	}
	direction := byte(1)
	if f.sending {
		direction = 0
	}
	out, err := s.queue([]byte{0x51, direction, f.Number, 2})
	if err != nil {
		h.node.chats[h.owner].endSession(h.peer)
		return Outbound{}, ErrSession
	}
	s.releaseFile()
	return out, nil
}

func (s *session) filePacket(data []byte, event *ChatEvent) error {
	f := s.file
	switch data[0] {
	case 0x50:
		if f != nil || len(data) < 47 || binary.BigEndian.Uint32(data[2:]) != 0 || !fileLabel(string(data[46:])) {
			return ErrTransfer
		}
		size := binary.BigEndian.Uint64(data[6:])
		if size > MaxPrivateFile {
			return ErrBudget
		}
		offer := FileOffer{string(data[46:]), int(size), [32]byte(data[14:]), data[1]}
		s.file = &transfer{FileOffer: offer}
		event.Offer = &offer
	case 0x51:
		if f == nil || len(data) != 4 || data[1] > 1 || (data[1] == 1) != f.sending || data[2] != f.Number {
			return ErrTransfer
		}
		switch data[3] {
		case 0:
			if !f.sending || f.accepted {
				return ErrTransfer
			}
			f.accepted = true
			event.FileAccepted = true
		case 2:
			s.releaseFile()
			event.Canceled = true
		default:
			return ErrTransfer
		}
	case 0x52:
		if f == nil || f.sending || !f.accepted || len(data) < 2 || data[1] != f.Number || len(data)-2 != min(fileChunk, f.Size-f.offset) {
			return ErrTransfer
		}
		f.offset += copy(f.data[f.offset:], data[2:])
		if f.offset == f.Size {
			if sha256.Sum256(f.data) != f.Digest || reservedClip(f.Name) && !validClip(f.Name, f.data) {
				s.releaseFile()
				return ErrTransfer
			}
			event.File = &ReceivedFile{f.FileOffer, f.data}
			s.handle.node.fileBytes -= len(f.data)
			s.file = nil
		}
	}
	return nil
}
