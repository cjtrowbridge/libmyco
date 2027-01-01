// Transient Tox presence and typing are disabled by default for each session.
// Expiry is checked when read and requires no polling or persistent history.
package myco

import (
	"context"
	"time"
)

type Presence struct {
	Online, Typing bool
}

func (h *ToxSession) AllowIndicators(ctx context.Context, enabled bool) error {
	h.node.mu.Lock()
	defer h.node.mu.Unlock()
	s, err := h.data(ctx)
	if err != nil {
		return err
	}
	if !enabled {
		s.online = time.Time{}
		s.typing = time.Time{}
		if len(s.pending) > 0 && indicator(s.pending[0]) {
			h.node.chats[h.owner].endSession(h.peer)
		}
	}
	s.indicators = enabled
	return nil
}

func indicator(code byte) bool {
	return code == 0x18 || code == 0x19 || code == 0x33
}

func (h *ToxSession) SendOnline(ctx context.Context, online bool) (Outbound, error) {
	if !online {
		return h.signal(ctx, []byte{0x19})
	}
	return h.signal(ctx, []byte{0x18})
}

func (h *ToxSession) SendTyping(ctx context.Context, typing bool) (Outbound, error) {
	if !typing {
		return h.signal(ctx, []byte{0x33, 0})
	}
	return h.signal(ctx, []byte{0x33, 1})
}

func (h *ToxSession) signal(ctx context.Context, data []byte) (Outbound, error) {
	h.node.mu.Lock()
	defer h.node.mu.Unlock()
	s, err := h.data(ctx)
	if err != nil {
		return Outbound{}, err
	}
	if !s.indicators {
		return Outbound{}, ErrContact
	}
	return s.queue(data)
}

func (s *session) indicate(data []byte, now time.Time) error {
	if data[0] == 0x33 {
		if len(data) != 2 || data[1] > 1 {
			return ErrMessage
		}
		s.typing = time.Time{}
		if s.indicators && data[1] == 1 {
			s.typing = now.Add(6 * time.Second)
		}
		return nil
	}
	if len(data) != 1 {
		return ErrMessage
	}
	s.online = time.Time{}
	if s.indicators && data[0] == 0x18 {
		s.online = now.Add(60 * time.Second)
	} else {
		s.typing = time.Time{}
	}
	return nil
}

func (h *ToxSession) Presence(ctx context.Context) (Presence, error) {
	h.node.mu.Lock()
	defer h.node.mu.Unlock()
	s, err := h.data(ctx)
	if err != nil {
		return Presence{}, err
	}
	now := time.Now()
	return Presence{now.Before(s.online), now.Before(s.typing)}, nil
}
