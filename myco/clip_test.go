// Reject inconsistent lengths and decoder inputs before returning any media.
// Exercise transfer cancellation without accessing hardware or external files.
package myco

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"testing"
)

func received(name string, data []byte) ReceivedFile {
	return ReceivedFile{FileOffer{Name: name, Size: len(data), Digest: sha256.Sum256(data)}, data}
}

func TestAV001Voice(t *testing.T) {
	for _, samples := range [][]int16{nil, make([]int16, VoiceSamples+1)} {
		_, err := VoiceClip(samples)
		if err != ErrClip {
			t.Fatal("sample count")
		}
	}
	samples := make([]int16, VoiceSamples)
	copy(samples, []int16{-32768, -1, 0, 1, 32767})
	raw, err := VoiceClip(samples)
	requireOK(t, err)
	file := received(VoiceName, raw)
	got, err := file.Voice()
	if err != nil || !slices.Equal(samples, got) {
		t.Fatal("sample mismatch")
	}
	for i := range 44 {
		raw[i] ^= 1
		if validClip(VoiceName, raw) {
			t.Fatal("invalid header", i)
		}
		raw[i] ^= 1
	}
	raw[44] ^= 1
	_, err = file.Voice()
	if err != ErrClip || validClip(VoiceName, raw[:45]) || validClip("a.mp3", raw) {
		t.Fatal("damaged audio")
	}
}

func TestAV002Video(t *testing.T) {
	frames := make([][]byte, VideoFrames)
	for i := range frames {
		frames[i] = bytes.Repeat([]byte{byte(i)}, VideoFrameBytes)
	}
	raw, err := VideoClip(frames)
	requireOK(t, err)
	file := received(VideoName, raw)
	got, err := file.Video()
	if err != nil || !slices.EqualFunc(got, frames, bytes.Equal) || cap(got[0]) != VideoFrameBytes {
		t.Fatal("bad frames")
	}
	for _, bad := range [][][]byte{nil, append(frames, nil), {make([]byte, 1)}} {
		_, err = VideoClip(bad)
		if err != ErrClip {
			t.Fatal("bad dimensions")
		}
	}
	for _, i := range []int{0, 11, len(videoHeader), len(raw) - stride} {
		raw[i] ^= 1
		_, err = received(VideoName, raw).Video()
		if err != ErrClip {
			t.Fatal("invalid frame", i)
		}
		raw[i] ^= 1
	}
	if validClip(VideoName, raw[:len(raw)-1]) {
		t.Fatal("short video")
	}
}

func TestAV002InvalidTransfer(t *testing.T) {
	ctx := t.Context()
	x, y, _, _ := sessionPair(t)
	confirmPair(t, x, y)
	_, err := x.OfferFile(ctx, VoiceName, []byte("wrong codec"))
	if err != ErrClip {
		t.Fatal("unsupported encoder")
	}
	raw, err := VideoClip([][]byte{make([]byte, VideoFrameBytes)})
	requireOK(t, err)
	out, err := x.OfferFile(ctx, VideoName, raw)
	requireOK(t, err)
	e := pass(t, x, y, out)
	accept(t, x, y, *e.Offer)
	cancel, err := x.CancelFile(ctx)
	requireOK(t, err)
	pass(t, x, y, cancel)
	_, s, err := y.active(ctx)
	requireOK(t, err)
	bad := []byte("unsupported")
	f := received(VoiceName, bad)
	s.file = &transfer{FileOffer: f.FileOffer, data: make([]byte, len(bad)), accepted: true}
	y.node.fileBytes += len(bad)
	if s.filePacket(append([]byte{0x52, 0}, bad...), &e) != ErrTransfer || e.File != nil || y.node.fileBytes != 0 {
		t.Fatal("malformed recording exposed")
	}
}
