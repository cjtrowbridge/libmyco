// Send one file chunk after the exact offer matches prior local approval.
// The relay sees a fixed pair of extra frames even on a clean refusal.
package myco

// The local caller owns the input for the duration of one exchange.
// Only an authenticated, complete file may escape through received.
type relayFile struct {
	label    string
	data     []byte
	expected FileOffer
	received *ReceivedFile
	declined bool
}

func (f *relayFile) valid(sender bool) bool {
	if f.declined || f.received != nil {
		return false
	}
	if sender {
		return f.expected == (FileOffer{}) && fileLabel(f.label) && len(f.data) <= fileChunk && (!reservedClip(f.label) || validClip(f.label, f.data))
	}
	return f.label == "" && f.data == nil && fileLabel(f.expected.Name) && f.expected.Number == 0 && f.expected.Size >= 0 && f.expected.Size <= fileChunk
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
		out, err := s.offerFile(f.label, f.data)
		return RelayEvent{Packet: out.Packet}, err
	case 7:
		if !r.sending() {
			if e.Offer == nil {
				return RelayEvent{}, ErrTransfer
			}
			if *e.Offer != f.expected {
				f.declined = true
				out, err := s.cancelFile()
				return RelayEvent{Packet: out.Packet}, err
			}
			out, err := s.acceptFile(f.expected, f.expected.Size)
			return RelayEvent{Packet: out.Packet}, err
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
			return RelayEvent{Done: true}, nil
		}
		if f.declined && s.acked == 1 && e.Reply == nil {
			ack := s.relayConfirm()
			ack.Done = true
			return ack, nil
		}
		if e.File != nil && s.acked == 1 && !f.declined {
			f.received = e.File
			return RelayEvent{Done: true, Packet: e.Reply}, nil
		}
	}
	return RelayEvent{}, ErrTransfer
}
