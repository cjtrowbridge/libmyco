// Publish one ordered Tox relay and connect approved sessions by onion.
// Neither side learns a new contact or DHT key through this service.
package myco

import (
	"context"
	"encoding/hex"
	"time"

	torlink "github.com/cjtrowbridge/libmyco/myco/internal/channel"
	"github.com/cjtrowbridge/libmyco/myco/internal/tox"
)

// runRelay is one locally scheduled operation. All openings precede
// client introductions and use only the primary guard of the signed epoch.
func (n *Node) runRelay(ctx context.Context, unlock serviceKey, docs map[[32]byte][]byte, open torlink.GuardStream, secret [32]byte, peers [2][32]byte, mode tox.Exchange) error {
	defer clear(secret[:])
	if mode.Packets() == 0 || unlock == nil || open == nil || !tox.AllowedPair(secret, peers) {
		return ErrSession
	}
	ctx, err := n.beginService(ctx)
	if err != nil {
		return err
	}
	defer n.endService()
	batch, err := n.signService(ctx, unlock, docs, open)
	if err != nil {
		return err
	}
	defer batch.Close()
	_, err = batch.Dispatch(ctx, docs, open)
	if err != nil {
		return err
	}
	return batch.ServePair(ctx, docs, open, secret, peers, mode)
}

// relayText consumes the session on every outcome. The caller supplies
// an independently authorized relay and current peer DHT key at session setup.
func (h *ToxSession) relayText(ctx context.Context, relay Introduction, text string, contact *torlink.Contact, docs map[[32]byte][]byte, open torlink.GuardStream) (RelayEvent, error) {
	return h.relayExchange(ctx, relay, text, nil, contact, docs, open)
}

func (h *ToxSession) relayExchange(ctx context.Context, relay Introduction, text string, file *relayFile, contact *torlink.Contact, docs map[[32]byte][]byte, open torlink.GuardStream) (RelayEvent, error) {
	defer h.Close()
	if relay.Protocol != "tox" || relay.Port != 33445 || !relay.valid(time.Now().Unix()) {
		return RelayEvent{}, ErrIntroduction
	}
	rawKey, _ := hex.DecodeString(relay.Identity)
	key := [32]byte(rawKey)
	onion, _ := onionKey(relay.Onion)
	ctx, cancel := context.WithDeadline(ctx, time.Unix(relay.Expires, 0))
	defer cancel()
	mode := tox.Text
	var hello []byte
	var err error
	if file == nil {
		hello, err = h.StartRelay(ctx, key, text)
	} else {
		mode = file.budget()
		if mode.Packets() == 0 {
			return RelayEvent{}, ErrTransfer
		}
		hello, err = h.StartRelayFile(ctx, key, file.label, file.data)
	}
	if err != nil {
		return RelayEvent{}, err
	}
	defer clear(hello)
	n := h.node
	n.mu.Lock()
	epoch := n.directory
	n.mu.Unlock()
	c, sub, err := n.transport.Connect(ctx, epoch, docs, onion, contact, open)
	if err != nil {
		return RelayEvent{}, err
	}
	defer c.Close()
	n.mu.Lock()
	_, _, err = h.active(ctx)
	n.mu.Unlock()
	if err != nil {
		return RelayEvent{}, err
	}
	var event RelayEvent
	err = c.SendRelay(ctx, sub, key, hello, mode, func(raw []byte) ([]byte, error) {
		step, err := h.RelayStep(ctx, raw)
		if err != nil {
			return nil, err
		}
		if step.Offer != nil {
			return h.DecideRelayFile(ctx, *step.Offer, *step.Offer == file.expected, file.expected.Size)
		}
		event = step
		return step.Packet, nil
	})
	if !event.Done {
		if err != nil {
			return RelayEvent{}, err
		}
		return RelayEvent{}, ErrSession
	}
	event.Packet = nil
	return event, err
}
