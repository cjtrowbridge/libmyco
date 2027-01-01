// Pack host-supplied recording buffers for explicit private transfer.
// Validate bounded, uncompressed formats without opening devices or codecs.
package myco

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

const (
	VoiceName       = "myco-voice.wav"
	VoiceRate       = 16000
	VoiceSamples    = 15 * VoiceRate
	VideoName       = "myco-video.y4m"
	VideoWidth      = 96
	VideoHeight     = 64
	VideoFPS        = 5
	VideoFrames     = 10 * VideoFPS
	VideoFrameBytes = VideoWidth * VideoHeight * 3 / 2
	videoHeader     = "YUV4MPEG2 W96 H64 F5:1 Ip A1:1 C420jpeg\n"
	frameHeader     = "FRAME\n"
	stride          = VideoFrameBytes + len(frameHeader)
)

var ErrClip = errors.New("myco: unsupported or malformed recording")

func waveHeader(size int) []byte {
	raw := binary.LittleEndian.AppendUint32([]byte("RIFF"), uint32(size+36))
	raw = append(raw, "WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00"...)
	raw = binary.LittleEndian.AppendUint32(raw, VoiceRate)
	raw = binary.LittleEndian.AppendUint32(raw, VoiceRate*2)
	raw = append(raw, "\x02\x00\x10\x00data"...)
	return binary.LittleEndian.AppendUint32(raw, uint32(size))
}

// VoiceClip packs signed mono PCM from a host-authorized recording.
// Use OfferFile with VoiceName after the sender approves distribution.
func VoiceClip(samples []int16) ([]byte, error) {
	if len(samples) == 0 || len(samples) > VoiceSamples {
		return nil, ErrClip
	}
	raw := make([]byte, 44+2*len(samples))
	copy(raw, waveHeader(len(raw)-44))
	for i, v := range samples {
		binary.LittleEndian.PutUint16(raw[44+i*2:], uint16(v))
	}
	return raw, nil
}

// VideoClip packs progressive, planar 8-bit Y, Cb, Cr 4:2:0 frames.
// Use OfferFile with VideoName. There is no embedded audio.
func VideoClip(frames [][]byte) ([]byte, error) {
	if len(frames) == 0 || len(frames) > VideoFrames {
		return nil, ErrClip
	}
	raw := make([]byte, 0, len(videoHeader)+len(frames)*stride)
	raw = append(raw, videoHeader...)
	for _, frame := range frames {
		if len(frame) != VideoFrameBytes {
			return nil, ErrClip
		}
		raw = append(raw, frameHeader...)
		raw = append(raw, frame...)
	}
	return raw, nil
}

func validClip(name string, raw []byte) bool {
	switch name {
	case VoiceName:
		size := len(raw) - 44
		return size > 0 && size <= 2*VoiceSamples && size%2 == 0 && bytes.Equal(raw[:44], waveHeader(size))
	case VideoName:
		rest, ok := bytes.CutPrefix(raw, []byte(videoHeader))
		if !ok || len(rest) == 0 || len(rest)%stride != 0 || len(rest) > VideoFrames*stride {
			return false
		}
		for len(rest) > 0 {
			if !bytes.HasPrefix(rest, []byte(frameHeader)) {
				return false
			}
			rest = rest[stride:]
		}
		return true
	}
	return false
}

func reservedClip(name string) bool {
	return name == VoiceName || name == VideoName
}

func (f ReceivedFile) recording(name string) bool {
	return f.Name == name && f.Size == len(f.Data) && validClip(name, f.Data) && sha256.Sum256(f.Data) == f.Digest
}

// Voice returns a fresh PCM buffer only on explicit host request.
func (f ReceivedFile) Voice() ([]int16, error) {
	if !f.recording(VoiceName) {
		return nil, ErrClip
	}
	samples := make([]int16, (len(f.Data)-44)/2)
	for i := range samples {
		samples[i] = int16(binary.LittleEndian.Uint16(f.Data[44+2*i:]))
	}
	return samples, nil
}

// Video returns frame views into the verified data. The host must keep
// that buffer immutable for playback and enforce the fixed frame rate.
func (f ReceivedFile) Video() ([][]byte, error) {
	if !f.recording(VideoName) {
		return nil, ErrClip
	}
	raw := f.Data[len(videoHeader):]
	frames := make([][]byte, 0, len(raw)/stride)
	for len(raw) > 0 {
		frames = append(frames, raw[len(frameHeader):stride:stride])
		raw = raw[stride:]
	}
	return frames, nil
}
