// Exercise public relay clients against a temporary two-party test peer.
// Use independent route numbers and only in-memory packets.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"strings"

	"github.com/cjtrowbridge/libmyco/myco"
	"golang.org/x/crypto/nacl/box"
)

type testRoute struct {
	client        *myco.ToxSession
	id            byte
	remote, local [32]byte
	up, down      [24]byte
}

func advanceNonce(n *[24]byte) {
	for i := len(n) - 1; i >= 0; i-- {
		n[i]++
		if n[i] != 0 {
			break
		}
	}
}

func (r *testRoute) read(frame []byte) []byte {
	if len(frame) < 19 || int(binary.BigEndian.Uint16(frame)) != len(frame)-2 {
		panic("relay length")
	}
	data, ok := box.Open(nil, frame[2:], &r.up, &r.remote, &r.local)
	if !ok {
		panic("relay frame")
	}
	advanceNonce(&r.up)
	return data
}

func (r *testRoute) write(data []byte) []byte {
	body := box.Seal(nil, data, &r.down, &r.remote, &r.local)
	advanceNonce(&r.down)
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(body))), body...)
}

func (r *testRoute) register(ctx context.Context, secret *[32]byte, hello []byte, expected, peer [32]byte) {
	if len(hello) != 128 || [32]byte(hello) != expected {
		panic("relay identity")
	}
	nonce := [24]byte(hello[32:])
	payload, ok := box.Open(nil, hello[56:], &nonce, &expected, secret)
	if !ok || len(payload) != 56 {
		panic("relay handshake")
	}
	r.remote = [32]byte(payload)
	r.up = [24]byte(payload[32:])
	pub, priv, err := box.GenerateKey(rand.Reader)
	check(err)
	r.local = *priv
	rand.Read(r.down[:])
	rand.Read(nonce[:])
	answer := box.Seal(nil, append(pub[:], r.down[:]...), &nonce, &expected, secret)
	request, err := r.client.RelayStep(ctx, append(nonce[:], answer...))
	check(err)
	if !bytes.Equal(r.read(request.Packet), append([]byte{0}, peer[:]...)) {
		panic("wrong relay target")
	}
	assigned := r.write(append([]byte{1, r.id}, peer[:]...))
	event, err := r.client.RelayStep(ctx, assigned)
	check(err)
	if event.Done || event.Packet != nil || event.Text != "" {
		panic("assignment before mutual registration")
	}
}

func relayExchange(ctx context.Context, left, right *myco.Node, a, b, mode string, body []byte) *myco.ReceivedFile {
	l, err := left.ToxDHTKey(ctx, a)
	check(err)
	r, err := right.ToxDHTKey(ctx, b)
	check(err)
	x, err := left.OpenToxSession(ctx, a, b, r, true)
	check(err)
	defer x.Close()
	y, err := right.OpenToxSession(ctx, b, a, l, false)
	check(err)
	defer y.Close()
	pub, secret, err := box.GenerateKey(rand.Reader)
	check(err)
	routes := [2]testRoute{{client: x, id: 33}, {client: y, id: 91}}
	file := strings.HasPrefix(mode, "file-")
	damage := strings.HasSuffix(mode, "damage")
	text := "new message after an uncertain delivery"
	label := "transfer.bin"
	var one, two []byte
	kinds := []byte{24, 25, 26, 26, 27, 27, 27, 27}
	if file {
		switch mode {
		case "file-invite", "file-grant", "file-deposit", "file-pickup", "file-receipt":
			label = mode + ".bin"
		case "file-voice":
			label = myco.VoiceName
			samples := make([]int16, myco.VoiceRate/2)
			samples[10] = 123
			body, err = myco.VoiceClip(samples)
			check(err)
		case "file-video":
			label = myco.VideoName
			body, err = myco.VideoClip([][]byte{make([]byte, myco.VideoFrameBytes), bytes.Repeat([]byte{43}, myco.VideoFrameBytes)})
			check(err)
		default:
			body = make([]byte, myco.MaxRelayFile)
			rand.Read(body)
		}
		input := bytes.Clone(body)
		one, err = x.StartRelayFile(ctx, *pub, label, input)
		check(err)
		clear(input)
		two, err = y.StartRelayFile(ctx, *pub, "", nil)
		check(err)
		count := (len(body) + 1370) / 1371
		if mode == "file-decline" {
			count = 1
		}
		for range count {
			kinds = append(kinds, 27, 27)
		}
	} else {
		if damage {
			text = "private relay delivery with a damaged receipt"
		}
		one, err = x.StartRelay(ctx, *pub, text)
		check(err)
		two, err = y.StartRelay(ctx, *pub, "")
		check(err)
	}
	routes[0].register(ctx, secret, one, l, r)
	routes[1].register(ctx, secret, two, r, l)
	var events [2]myco.RelayEvent
	for i := range routes {
		route := &routes[i]
		events[i], err = route.client.RelayStep(ctx, route.write([]byte{2, route.id}))
		check(err)
		if events[i].Done || events[i].Text != "" || (i == 0) != (events[i].Packet != nil) {
			panic("unexpected relay notification")
		}
	}
	for i, kind := range kinds {
		from := &routes[i%2]
		to := &routes[1-i%2]
		data := from.read(events[i%2].Packet)
		if len(data) < 2 || data[0] != from.id || data[1] != kind || bytes.Contains(data, []byte(text)) || file && bytes.Contains(data, body[:min(32, len(body))]) {
			panic("wrong relay payload")
		}
		data[0] = to.id
		frame := to.write(data)
		if damage && i == len(kinds)-1 {
			frame[len(frame)-1] ^= 1
			event, err := to.client.RelayStep(ctx, frame)
			if err != myco.ErrSession || event.Done || event.Packet != nil || event.Text != "" || event.File != nil {
				panic("corrupt acknowledgment accepted")
			}
			return nil
		}
		event, err := to.client.RelayStep(ctx, frame)
		check(err)
		if file {
			checkRelayFile(ctx, to.client, &event, label, body, i, len(kinds), mode == "file-decline")
			if mode == "file-stop" && i == 8 {
				check(y.Close())
				check(x.Close())
				_, err = x.RelayStep(ctx, event.Packet)
				if err == nil {
					panic("closed sender continued")
				}
				return nil
			}
			events[1-i%2] = event
			continue
		}
		want := ""
		if i == 6 {
			want = text
		}
		if event.Text != want || event.Done != (i >= 6) || (event.Packet == nil) != (i == 7) {
			panic("unexpected delivery state")
		}
		events[1-i%2] = event
	}
	return events[1].File
}

func checkRelayFile(ctx context.Context, h *myco.ToxSession, event *myco.RelayEvent, label string, body []byte, i, total int, decline bool) {
	if event.Text != "" || event.Done != (i >= total-2) || event.Canceled != (i >= total-2 && decline) || (event.Offer != nil) != (i == 6) || (event.File != nil) != (i == total-2 && !decline) {
		panic("unexpected file state")
	}
	expected := myco.FileOffer{Name: label, Size: len(body), Digest: sha256.Sum256(body)}
	if i == 6 {
		if *event.Offer != expected || event.Packet != nil {
			panic("premature reply")
		}
		offer := *event.Offer
		changed := offer
		changed.Digest[0] ^= 1
		packet, err := h.DecideRelayFile(ctx, changed, true, len(body))
		if err != myco.ErrTransfer || packet != nil {
			panic("changed offer")
		}
		packet, err = h.DecideRelayFile(ctx, offer, true, len(body)-1)
		if err != myco.ErrBudget || packet != nil {
			panic("file limit")
		}
		event.Packet, err = h.DecideRelayFile(ctx, offer, !decline, len(body))
		check(err)
		packet, err = h.DecideRelayFile(ctx, offer, true, len(body))
		if err != myco.ErrTransfer || packet != nil {
			panic("repeated decision")
		}
	}
	if event.File != nil && (event.File.FileOffer != expected || !bytes.Equal(event.File.Data, body)) {
		panic("file changed")
	}
	if event.File != nil && label == myco.VoiceName {
		samples, err := event.File.Voice()
		check(err)
		if len(samples) != myco.VoiceRate/2 || samples[10] != 123 {
			panic("corrupt voice")
		}
	}
	if event.File != nil && label == myco.VideoName {
		frames, err := event.File.Video()
		check(err)
		if len(frames) != 2 || frames[1][0] != 43 {
			panic("corrupt video")
		}
	}
	if (event.Packet == nil) != (i == total-1) {
		panic("missing relay response")
	}
}

// Only a prearranged pair may exchange this single-use value. Never
// interpret an unsolicited filename as a grant or a group invitation.
func provision(ctx context.Context, from, to *myco.Node, a, b, purpose string, value [32]byte) [32]byte {
	defer clear(value[:])
	received := relayExchange(ctx, from, to, a, b, purpose, value[:])
	if received == nil || len(received.Data) != 32 || received.Name != purpose+".bin" {
		panic("incomplete provisioning")
	}
	defer clear(received.Data)
	return [32]byte(received.Data)
}
