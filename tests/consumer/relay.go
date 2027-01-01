// Exercise public relay clients against a temporary two-party test peer.
// Use independent route numbers and only in-memory packets.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"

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

func relayExchange(ctx context.Context, left, right *myco.Node, a, b string, damage bool) {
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
	text := "new message after an uncertain delivery"
	if damage {
		text = "private relay delivery with a damaged receipt"
	}
	one, err := x.StartRelay(ctx, *pub, text)
	check(err)
	two, err := y.StartRelay(ctx, *pub, "")
	check(err)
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
	for i, kind := range []byte{24, 25, 26, 26, 27, 27, 27, 27} {
		from := &routes[i%2]
		to := &routes[1-i%2]
		data := from.read(events[i%2].Packet)
		if len(data) < 2 || data[0] != from.id || data[1] != kind || bytes.Contains(data, []byte(text)) {
			panic("wrong relay payload")
		}
		data[0] = to.id
		frame := to.write(data)
		if damage && i == 7 {
			frame[len(frame)-1] ^= 1
			event, err := to.client.RelayStep(ctx, frame)
			if err != myco.ErrSession || event.Done || event.Packet != nil || event.Text != "" {
				panic("corrupt acknowledgment accepted")
			}
			return
		}
		event, err := to.client.RelayStep(ctx, frame)
		check(err)
		want := ""
		if i == 6 {
			want = text
		}
		if event.Text != want || event.Done != (i >= 6) || (event.Packet == nil) != (i == 7) {
			panic("unexpected delivery state")
		}
		events[1-i%2] = event
	}
}
