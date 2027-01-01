// Supply synthetic host buffers and delay readback until both sessions end.
// No camera, microphone, local media file or playback process participates.
package main

import (
	"bytes"
	"context"
	"slices"

	"github.com/cjtrowbridge/libmyco/myco"
)

func recordings(ctx context.Context, x, y *myco.ToxSession) func() {
	for _, name := range []string{myco.VoiceName, myco.VideoName} {
		_, err := x.OfferFile(ctx, name, []byte("damaged"))
		if err != myco.ErrClip {
			panic("invalid recording")
		}
	}
	samples := make([]int16, myco.VoiceRate)
	samples[200] = 17
	audio, err := myco.VoiceClip(samples)
	check(err)
	frames := make([][]byte, myco.VideoFPS)
	for i := range frames {
		frames[i] = bytes.Repeat([]byte{byte(61 + i)}, myco.VideoFrameBytes)
	}
	video, err := myco.VideoClip(frames)
	check(err)
	privateFile(ctx, x, y, myco.VoiceName, audio, "decline")
	privateFile(ctx, x, y, myco.VideoName, video, "cancel")
	voice := privateFile(ctx, x, y, myco.VoiceName, audio, "complete")
	clip := privateFile(ctx, x, y, myco.VideoName, video, "complete")
	return func() {
		pcm, err := voice.Voice()
		check(err)
		pictures, err := clip.Video()
		check(err)
		if !slices.Equal(samples, pcm) || !slices.EqualFunc(frames, pictures, bytes.Equal) {
			panic("recording changed")
		}
	}
}
