// Test the cell ceiling with verified uncompressed recordings.
// Decode only the returned complete file and never activate a device.
package myco

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/cjtrowbridge/libmyco/myco/internal/tox"
)

func trialPayload(t *testing.T, mode string) *relayFile {
	t.Helper()
	switch mode {
	case "file-voice":
		samples := make([]int16, (MaxRelayFile-44)/2)
		samples[0], samples[len(samples)-1] = 7, -9
		body, err := VoiceClip(samples)
		requireOK(t, err)
		return &relayFile{label: VoiceName, data: body}
	case "file-video":
		frames := [][]byte{bytes.Repeat([]byte{11}, VideoFrameBytes), bytes.Repeat([]byte{27}, VideoFrameBytes)}
		body, err := VideoClip(frames)
		requireOK(t, err)
		return &relayFile{label: VideoName, data: body}
	}
	return &relayFile{label: "test.bin", data: bytes.Repeat([]byte{17}, fileChunk)}
}

func checkTrialClip(t *testing.T, mode string, file *ReceivedFile) {
	t.Helper()
	if file == nil {
		t.Fatal("missing verified file")
	}
	switch mode {
	case "file-voice":
		samples, err := file.Voice()
		requireOK(t, err)
		if len(samples) != (MaxRelayFile-44)/2 || samples[0] != 7 || samples[len(samples)-1] != -9 {
			t.Fatal("voice samples")
		}
	case "file-video":
		frames, err := file.Video()
		requireOK(t, err)
		if len(frames) != 2 || frames[0][0] != 11 || frames[1][VideoFrameBytes-1] != 27 {
			t.Fatal("video frames")
		}
	}
}

func TestAV001PublishedClips(t *testing.T) {
	for _, mode := range []string{"file-voice", "file-video"} {
		t.Run(mode, func(t *testing.T) {
			publishedRelay(t, mode)
		})
	}
}

func TestMSG004RelayProgress(t *testing.T) {
	r := &routeState{file: new(relayFile), step: 8}
	s := session{relay: r, file: &transfer{accepted: true}}
	s.acked = 1
	s.received = 2
	reply := ChatEvent{Reply: []byte{1}}
	_, err := s.fileStep(reply)
	if err != ErrTransfer {
		t.Fatal("advanced without data")
	}
	s.file.offset = fileChunk
	first, err := s.fileStep(reply)
	if err != nil || first.Done || first.File != nil {
		t.Fatal("premature completion")
	}
	r.step++
	_, err = s.fileStep(reply)
	if err != ErrTransfer {
		t.Fatal("duplicate chunk")
	}
	x, y, _, _ := sessionPair(t)
	relay := Introduction{"tox", onionAddress([32]byte{1}), 33445, strings.Repeat("AB", 32), time.Now().Unix() + 120}
	file := &relayFile{expected: FileOffer{Size: MaxRelayFile + 1}}
	_, err = y.relayExchange(t.Context(), relay, "", file, nil, nil, nil)
	if err != ErrTransfer {
		t.Fatal("invalid receive allowance")
	}
	requireOK(t, x.Close())
}

func TestMSG004RelayStop(t *testing.T) {
	x, y, _, _ := sessionPair(t)
	ctx := t.Context()
	confirmPair(t, x, y)
	offer := startFile(t, x, y, bytes.Repeat([]byte{123}, MaxRelayFile))
	accept(t, x, y, offer)
	chunk, _, err := x.NextFileChunk(ctx)
	requireOK(t, err)
	s := y.node.chats[y.owner].sessions[y.peer]
	s.relay = &routeState{client: new(tox.Client), file: new(relayFile), step: 8}
	e, err := s.relayPayload(y.node.chats[y.owner], chunk.Packet)
	if err != nil || e.File != nil || e.Done || s.file.offset != fileChunk {
		t.Fatal("invalid partial", err)
	}
	partial := s.file.data
	requireOK(t, y.Close())
	requireOK(t, x.Close())
	if x.node.fileBytes != 0 || y.node.fileBytes != 0 || !bytes.Equal(partial, make([]byte, MaxRelayFile)) {
		t.Fatal("partial buffer retained")
	}
}
