package main

import (
	"encoding/hex"
	"testing"
)

func TestARC4MatchesPublishedDMRFrame(t *testing.T) {
	key := [5]byte{0x37, 0x33, 0x74, 0xAB, 0xE8}
	plain1, _ := hex.DecodeString("F815F8CE4CBF00")
	plain2, _ := hex.DecodeString("F815F8CE4CFC80")
	want1, _ := hex.DecodeString("AB67353A058400")
	want2, _ := hex.DecodeString("D212DB39BAAD80")
	frames := make([][frameBytes]byte, 2)
	copy(frames[0][:], plain1)
	copy(frames[1][:], plain2)
	cryptFrames(frames, key, 0x531699C4)
	for i, want := range [][]byte{want1, want2} {
		var expected [frameBytes]byte
		copy(expected[:], want)
		if frames[i] != expected {
			t.Fatalf("frame %d ciphertext %X, want %X", i, frames[i], expected)
		}
	}
	cryptFrames(frames, key, 0x531699C4)
	for i, want := range [][]byte{plain1, plain2} {
		var expected [frameBytes]byte
		copy(expected[:], want)
		if frames[i] != expected {
			t.Fatalf("frame %d round-trip %X, want %X", i, frames[i], expected)
		}
	}
}

func TestKnownPIHeaderAndCRC(t *testing.T) {
	pi, err := decodePIHeader("21100F531699C40000010810")
	if err != nil {
		t.Fatal(err)
	}
	if pi[0] != arc4AlgorithmID || pi[1] != motorolaFID || pi[2] != 0x0F {
		t.Fatalf("unexpected PI fields: %X", pi[:3])
	}
	if got := uint32(pi[3])<<24 | uint32(pi[4])<<16 | uint32(pi[5])<<8 | uint32(pi[6]); got != 0x531699C4 {
		t.Fatalf("MI %08X, want 531699C4", got)
	}
}

func TestEncryptedCallFramesAcrossSuperframesRoundTrip(t *testing.T) {
	key := [5]byte{1, 2, 3, 4, 5}
	frames := make([][frameBytes]byte, 37)
	for i := range frames {
		for j := range frames[i] {
			frames[i][j] = byte(i*13 + j*7)
		}
	}
	original := append([][frameBytes]byte(nil), frames...)
	cryptFrames(frames, key, 0x12345678)
	cryptFrames(frames, key, 0x12345678)
	for i := range frames {
		if frames[i] != original[i] {
			t.Fatalf("frame %d failed round trip: %X != %X", i, frames[i], original[i])
		}
	}
}

func TestEncodePIHeaderMatchesPublishedHeader(t *testing.T) {
	pi, err := encodePIHeader(0x0F, 0x531699C4, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(pi[:]); got != "21100f531699c40000010810" {
		t.Fatalf("PI header %s, want 21100f531699c40000010810", got)
	}
}
