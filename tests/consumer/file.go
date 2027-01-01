// Exercise private file consent, refusal, partial cancellation and success.
// No remote name is used for a filesystem operation.
package main

import (
	"bytes"
	"context"

	"github.com/cjtrowbridge/libmyco/myco"
)

func sendPacket(ctx context.Context, from, to *myco.ToxSession, out myco.Outbound) myco.ChatEvent {
	event, err := to.Receive(ctx, out.Packet)
	check(err)
	_, err = from.Receive(ctx, event.Reply)
	check(err)
	return event
}

func privateFile(ctx context.Context, x, y *myco.ToxSession, name string, data []byte, mode string) *myco.ReceivedFile {
	out, err := x.OfferFile(ctx, name, data)
	check(err)
	offer := sendPacket(ctx, x, y, out).Offer
	if offer == nil || offer.Size != len(data) {
		panic("wrong offer")
	}
	if mode == "decline" {
		decline, err := y.CancelFile(ctx)
		check(err)
		if !sendPacket(ctx, y, x, decline).Canceled {
			panic("decline")
		}
		return nil
	}
	approved, err := y.AcceptFile(ctx, *offer, len(data))
	check(err)
	if !sendPacket(ctx, y, x, approved).FileAccepted {
		panic("acceptance")
	}
	for {
		chunk, last, err := x.NextFileChunk(ctx)
		check(err)
		event := sendPacket(ctx, x, y, chunk)
		if last {
			if event.File == nil || !bytes.Equal(data, event.File.Data) {
				panic("invalid complete file")
			}
			return event.File
		}
		if event.File != nil {
			panic("partial file")
		}
		if mode == "cancel" {
			cancel, err := x.CancelFile(ctx)
			check(err)
			if !sendPacket(ctx, x, y, cancel).Canceled {
				panic("cancel")
			}
			return nil
		}
	}
}
