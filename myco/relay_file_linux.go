// Send one file chunk after the recipient approves the exact offer.
// The relay sees a fixed pair of extra frames even on a clean refusal.
package myco

import "context"

// MaxRelayFile caps a one-chunk transfer over the paired relay.
const MaxRelayFile = fileChunk

// StartRelayFile opens a dedicated file exchange. The initiator supplies
// a label and bytes, the recipient an empty label and nil. Pass frames to
// RelayStep. Both clients and the pinned relay must select file mode.
// Close on interruption. Use these packets only inside Tor.
func (h *ToxSession) StartRelayFile(ctx context.Context, relay [32]byte, label string, data []byte) ([]byte, error) {
	return h.startRelay(ctx, relay, "", &relayFile{label: label, data: data})
}

func (s *session) awaitDecision() bool {
	r := s.relay
	return r != nil && r.file != nil && r.step == 7 && !r.sending() && s.file != nil && !s.file.accepted
}

// DecideRelayFile returns the one reply for this exact offer. An accepted
// offer reserves at most limit bytes. On budget failure decline or close.
func (h *ToxSession) DecideRelayFile(ctx context.Context, offer FileOffer, accept bool, limit int) ([]byte, error) {
	h.node.mu.Lock()
	defer h.node.mu.Unlock()
	c, s, err := h.active(ctx)
	if err != nil {
		return nil, err
	}
	if !s.awaitDecision() || s.file.FileOffer != offer {
		return nil, ErrTransfer
	}
	var out Outbound
	if accept {
		out, err = s.acceptFile(offer, limit)
	} else {
		s.relay.file.declined = true
		out, err = s.cancelFile()
	}
	if err != nil {
		return nil, err
	}
	packet, err := s.relay.client.Wrap(out.Packet)
	if err != nil {
		c.endSession(h.peer)
		return nil, ErrSession
	}
	return packet, nil
}

// Only a local scheduled job uses expected for prior approval.
type relayFile struct {
	label    string
	data     []byte
	expected FileOffer
	declined bool
}

func (f *relayFile) valid(sender bool) bool {
	if f.declined {
		return false
	}
	if sender {
		return f.expected == (FileOffer{}) && fileLabel(f.label) && len(f.data) <= fileChunk && (!reservedClip(f.label) || validClip(f.label, f.data))
	}
	return f.label == "" && f.data == nil && f.expected == (FileOffer{})
}

func (r *routeState) sending() bool {
	return r.text != "" || r.file != nil && r.file.label != ""
}

func (s *session) fileStep(e ChatEvent) (RelayEvent, error) {
	r := s.relay
	f := r.file
	switch r.step {
	case 6:
		if !s.confirmed || e.Reply != nil {
			return RelayEvent{}, ErrSession
		}
		if !r.sending() {
			return s.relayConfirm(), nil
		}
		out, err := s.sendOffer()
		return RelayEvent{Packet: out.Packet}, err
	case 7:
		if !r.sending() {
			if e.Offer == nil || e.Offer.Size > MaxRelayFile || e.Offer.Number != 0 {
				return RelayEvent{}, ErrTransfer
			}
			return RelayEvent{Offer: e.Offer}, nil
		}
		if s.acked != 1 {
			return RelayEvent{}, ErrSession
		}
		if e.Canceled {
			f.declined = true
			return RelayEvent{Packet: e.Reply}, nil
		}
		if !e.FileAccepted {
			return RelayEvent{}, ErrTransfer
		}
		out, _, err := s.nextChunk()
		return RelayEvent{Packet: out.Packet}, err
	case 8:
		if r.sending() {
			if s.acked != s.sent || e.Reply != nil || s.file != nil {
				return RelayEvent{}, ErrSession
			}
			return RelayEvent{Done: true, Canceled: f.declined}, nil
		}
		if f.declined && s.acked == 1 && e.Reply == nil {
			ack := s.relayConfirm()
			ack.Done = true
			ack.Canceled = true
			return ack, nil
		}
		if e.File != nil && s.acked == 1 && !f.declined {
			return RelayEvent{Done: true, Packet: e.Reply, File: e.File}, nil
		}
	}
	return RelayEvent{}, ErrTransfer
}
