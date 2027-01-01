// Bind a single Tox TCP route to an approved net_crypto session.
// Process packets synchronously. No application-selected dial or socket.
package myco

import (
	"context"

	"github.com/cjtrowbridge/libmyco/myco/internal/tox"
)

type routeState struct {
	file   *relayFile
	client *tox.Client
	step   int
	text   string
}

// RelayEvent carries at most one return frame. Send even a final frame.
// A sender's Done requires authenticated peer acknowledgment. Canceled
// distinguishes refusal. Respond to Offer with DecideRelayFile before
// processing more frames. A non-nil File belongs to the recipient.
type RelayEvent struct {
	Packet   []byte
	Text     string
	Done     bool
	Offer    *FileOffer
	File     *ReceivedFile
	Canceled bool
}

// StartRelay starts an isolated exchange through a pinned Tox TCP relay.
// The initiator supplies one text, the receiver an empty string. Close
// the session on interruption. Never use the returned bytes outside Tor.
func (h *ToxSession) StartRelay(ctx context.Context, relay [32]byte, text string) ([]byte, error) {
	return h.startRelay(ctx, relay, text, nil)
}

func (h *ToxSession) startRelay(ctx context.Context, relay [32]byte, text string, file *relayFile) ([]byte, error) {
	h.node.mu.Lock()
	defer h.node.mu.Unlock()
	c, s, err := h.active(ctx)
	if err != nil {
		return nil, err
	}
	if file != nil && (text != "" || !file.valid(s.stage == 0)) {
		return nil, ErrTransfer
	}
	if s.relay != nil || s.stage != 0 && s.stage != 24 || file == nil && (s.stage == 0) != (text != "") || len(text) > MaxText || text != "" && !validMessage([]byte(text)) || relay == h.owner || relay == h.peer {
		return nil, ErrSession
	}
	mode := tox.Text
	if file != nil {
		mode = tox.MaxChunks
	}
	client, first, err := mode.Start(c.dht, relay, s.remoteDHT)
	if err != nil {
		return nil, ErrSession
	}
	if file != nil {
		if s.stage == 0 {
			err = s.reserveOffer(file.label, file.data)
			if err != nil {
				*client = tox.Client{}
				return nil, err
			}
		}
		file = &relayFile{label: file.label}
	}
	s.relay = &routeState{client: client, text: text, file: file}
	return first, nil
}

// RelayStep accepts one complete relay frame including its length prefix,
// except for the initial 96-byte handshake reply. End on error or Done.
func (h *ToxSession) RelayStep(ctx context.Context, raw []byte) (RelayEvent, error) {
	h.node.mu.Lock()
	defer h.node.mu.Unlock()
	c, s, err := h.active(ctx)
	if err != nil {
		return RelayEvent{}, err
	}
	if s.relay == nil {
		return RelayEvent{}, ErrSession
	}
	if s.awaitDecision() {
		c.endSession(h.peer)
		return RelayEvent{}, ErrSession
	}
	e, err := s.advance(c, raw)
	if err != nil || e.Done {
		c.endSession(h.peer)
	}
	if err != nil {
		return RelayEvent{}, ErrSession
	}
	return e, nil
}

func (s *session) advance(c *chat, raw []byte) (RelayEvent, error) {
	r := s.relay
	r.step++
	if r.step <= 3 {
		out, err := r.client.Advance(c.dht, raw)
		if err != nil || r.step != 3 || !r.sending() {
			return RelayEvent{Packet: out}, err
		}
		raw = nil
	} else {
		packet, err := r.client.Unwrap(raw)
		if err != nil {
			return RelayEvent{}, err
		}
		raw = packet
	}
	event, err := s.relayPayload(c, raw)
	if err != nil {
		return RelayEvent{}, err
	}
	if len(event.Packet) > 0 {
		event.Packet, err = r.client.Wrap(event.Packet)
	}
	return event, err
}

func (s *session) relayPayload(c *chat, raw []byte) (RelayEvent, error) {
	r := s.relay
	if r.step <= 5 {
		packet, err := s.handshake(c, raw)
		if err != nil {
			return RelayEvent{}, err
		}
		if packet != nil {
			return RelayEvent{Packet: packet}, nil
		}
		return s.relayConfirm(), nil
	}
	e, err := s.receivePacket(raw)
	if err != nil {
		return RelayEvent{}, err
	}
	if s.relay != r {
		return RelayEvent{}, ErrSession
	}
	if r.file != nil {
		return s.fileStep(e)
	}
	if r.step == 6 {
		if !s.confirmed || e.Reply != nil {
			return RelayEvent{}, ErrSession
		}
		if r.text == "" {
			return s.relayConfirm(), nil
		}
		s.sent = 1
		return RelayEvent{Packet: s.encrypt(append([]byte{0x40}, r.text...), 0)}, nil
	}
	if r.text != "" {
		if s.acked != 1 || e.Reply != nil {
			return RelayEvent{}, ErrSession
		}
		return RelayEvent{Done: true}, nil
	}
	if e.Text == "" {
		return RelayEvent{}, ErrSession
	}
	return RelayEvent{Done: true, Text: e.Text, Packet: e.Reply}, nil
}

func (s *session) relayConfirm() RelayEvent {
	s.offered = true
	return RelayEvent{Packet: s.encrypt([]byte{1}, s.sent)}
}

func (r *routeState) clear() {
	*r.client = tox.Client{}
	*r = routeState{}
}
