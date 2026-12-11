package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/USA-RedDragon/dmrgo/v2/enums"
	"github.com/USA-RedDragon/dmrgo/v2/transport/ipsc"
	"github.com/USA-RedDragon/dmrgo/v2/vocoder"
)

const (
	maxBodyBytes      = 1 << 20
	maxVoiceFrames    = 18 * 250
	framesPerSuperfrm = 18
	frameBytes        = 7
	arc4DropBytes     = 256
	arc4AlgorithmID   = 0x21
	motorolaFID       = 0x10
)

type service struct {
	keyID uint8
	key   [5]byte
	token []byte
}

type encryptRequest struct {
	Target           uint32   `json:"target"`
	MessageIndicator *uint32  `json:"message_indicator,omitempty"`
	Frames           []string `json:"frames"`
}

type decryptRequest struct {
	PIHeaderHex string   `json:"pi_header_hex"`
	Frames      []string `json:"frames"`
}

type inspectIPSCRequest struct {
	PacketHex        string `json:"packet_hex"`
	AuthTrailerBytes int    `json:"auth_trailer_bytes,omitempty"`
}

type inspectIPSCResponse struct {
	Opcode        string   `json:"opcode"`
	CallSequence  uint8    `json:"call_sequence"`
	SourceID      uint32   `json:"source_id"`
	DestinationID uint32   `json:"destination_id"`
	Timeslot      int      `json:"timeslot"`
	Encrypted     bool     `json:"encrypted"`
	CallEnd       bool     `json:"call_end"`
	RTPSequence   uint16   `json:"rtp_sequence"`
	RTPTimestamp  uint32   `json:"rtp_timestamp"`
	BurstType     string   `json:"burst_type"`
	VoiceLayout   string   `json:"voice_layout,omitempty"`
	Frames        []string `json:"frames,omitempty"`
	BadFrames     []bool   `json:"bad_frames,omitempty"`
	DataType      string   `json:"data_type,omitempty"`
	DataTypeCode  uint8    `json:"data_type_code,omitempty"`
	DataBits      uint16   `json:"data_bits,omitempty"`
	DataHex       string   `json:"data_hex,omitempty"`
	PrivacyHeader bool     `json:"privacy_header,omitempty"`
}

type callResponse struct {
	Algorithm        string   `json:"algorithm"`
	KeyID            uint8    `json:"key_id"`
	MessageIndicator uint32   `json:"message_indicator"`
	PIHeaderHex      string   `json:"pi_header_hex"`
	Frames           []string `json:"frames"`
}

func main() {
	s, err := loadConfig()
	if err != nil {
		log.Fatal(err)
	}
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.Handle("POST /v1/encrypt-call", s.auth(http.HandlerFunc(s.encryptCall)))
	mux.Handle("POST /v1/decrypt-call", s.auth(http.HandlerFunc(s.decryptCall)))
	mux.Handle("POST /v1/inspect-ipsc", s.auth(http.HandlerFunc(s.inspectIPSC)))
	log.Printf("ARC4 Enhanced Privacy service listening on %s (key ID %d)", addr, s.keyID)
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           harden(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Fatal(httpServer.ListenAndServe())
}

func loadConfig() (*service, error) {
	keyHex := strings.TrimSpace(os.Getenv("RADIO_ARC4_KEY_HEX"))
	if len(keyHex) != 10 {
		return nil, errors.New("RADIO_ARC4_KEY_HEX must be exactly 10 hexadecimal characters (5 bytes)")
	}
	keyBytes, err := hex.DecodeString(keyHex)
	if err != nil || len(keyBytes) != 5 {
		return nil, errors.New("RADIO_ARC4_KEY_HEX is not a valid 40-bit key")
	}
	idValue, err := strconv.Atoi(strings.TrimSpace(os.Getenv("RADIO_KEY_ID")))
	if err != nil || idValue < 0 || idValue > 255 {
		return nil, errors.New("RADIO_KEY_ID must be an integer from 0 to 255")
	}
	token := strings.TrimSpace(os.Getenv("RADIO_API_TOKEN"))
	if len(token) < 32 {
		return nil, errors.New("RADIO_API_TOKEN must be set and at least 32 characters")
	}
	s := &service{keyID: uint8(idValue), token: []byte(token)}
	copy(s.key[:], keyBytes)
	return s, nil
}

func harden(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		next.ServeHTTP(w, r)
	})
}

func (s *service) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, prefix) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		got := []byte(strings.TrimPrefix(auth, prefix))
		if len(got) != len(s.token) || subtle.ConstantTimeCompare(got, s.token) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *service) encryptCall(w http.ResponseWriter, r *http.Request) {
	var req encryptRequest
	if err := decodeJSON(w, r, &req); err != nil {
		http.Error(w, "invalid JSON request", http.StatusBadRequest)
		return
	}
	if req.Target > 0xFFFFFF {
		http.Error(w, "target must fit the 24-bit DMR destination field", http.StatusBadRequest)
		return
	}
	frames, err := decodeFrames(req.Frames)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	mi := uint32(0)
	if req.MessageIndicator != nil {
		mi = *req.MessageIndicator
	} else if err := binary.Read(rand.Reader, binary.BigEndian, &mi); err != nil {
		http.Error(w, "could not generate message indicator", http.StatusInternalServerError)
		return
	}
	pi, err := encodePIHeader(s.keyID, mi, req.Target)
	if err != nil {
		http.Error(w, "could not encode privacy header", http.StatusInternalServerError)
		return
	}
	cryptFrames(frames, s.key, mi)
	writeJSON(w, callResponse{
		Algorithm:        "Motorola Enhanced Privacy (ARC4-40)",
		KeyID:            s.keyID,
		MessageIndicator: mi,
		PIHeaderHex:      hex.EncodeToString(pi[:]),
		Frames:           encodeFrames(frames),
	})
}

func (s *service) decryptCall(w http.ResponseWriter, r *http.Request) {
	var req decryptRequest
	if err := decodeJSON(w, r, &req); err != nil {
		http.Error(w, "invalid JSON request", http.StatusBadRequest)
		return
	}
	pi, err := decodePIHeader(req.PIHeaderHex)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if pi[0] != arc4AlgorithmID || pi[1] != motorolaFID {
		http.Error(w, "PI header is not Motorola ARC4 Enhanced Privacy", http.StatusBadRequest)
		return
	}
	if pi[2] != s.keyID {
		http.Error(w, "PI header key ID does not match the configured key", http.StatusBadRequest)
		return
	}
	frames, err := decodeFrames(req.Frames)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	mi := binary.BigEndian.Uint32(pi[3:7])
	cryptFrames(frames, s.key, mi)
	writeJSON(w, callResponse{
		Algorithm:        "Motorola Enhanced Privacy (ARC4-40)",
		KeyID:            s.keyID,
		MessageIndicator: mi,
		PIHeaderHex:      strings.ToLower(req.PIHeaderHex),
		Frames:           encodeFrames(frames),
	})
}

func (s *service) inspectIPSC(w http.ResponseWriter, r *http.Request) {
	var req inspectIPSCRequest
	if err := decodeJSON(w, r, &req); err != nil {
		http.Error(w, "invalid JSON request", http.StatusBadRequest)
		return
	}
	if req.AuthTrailerBytes != 0 && req.AuthTrailerBytes != 20 {
		http.Error(w, "auth_trailer_bytes must be 0 or 20 (HMAC-SHA1)", http.StatusBadRequest)
		return
	}
	packet, err := hex.DecodeString(req.PacketHex)
	if err != nil || len(packet) < 31+req.AuthTrailerBytes {
		http.Error(w, "packet_hex must contain a complete IPSC user packet", http.StatusBadRequest)
		return
	}
	if req.AuthTrailerBytes > 0 {
		packet = packet[:len(packet)-req.AuthTrailerBytes]
	}
	u, err := ipsc.DecodeUser(packet)
	if err != nil {
		http.Error(w, "invalid or unsupported IPSC user packet: "+err.Error(), http.StatusBadRequest)
		return
	}
	timeslot := 1
	if uint8(u.Info)&0x20 != 0 {
		timeslot = 2
	}
	resp := inspectIPSCResponse{
		Opcode: u.Opcode.String(), CallSequence: u.CallSeq, SourceID: u.Source,
		DestinationID: u.Destination, Timeslot: timeslot,
		Encrypted: u.Info.Privacy(), CallEnd: u.Info.End(),
		RTPSequence: u.RTP.Seq, RTPTimestamp: u.RTP.Timestamp,
		BurstType: u.Burst.Type().String(),
	}
	if u.IsVoice() {
		frames, bad := vocoder.UnpackAMBEVoiceFlags(u.Voice.AMBE)
		bad[0] = u.Voice.Control&0x01 != 0
		resp.VoiceLayout = voiceLayoutName(u.Voice.Layout)
		resp.Frames = make([]string, len(frames))
		resp.BadFrames = make([]bool, len(frames))
		for i := range frames {
			resp.Frames[i] = hex.EncodeToString(frames[i][:])
			resp.BadFrames[i] = bad[i]
		}
	} else if dt, ok := u.Burst.Type().DataType(); ok {
		resp.DataType = dt.String()
		resp.DataTypeCode = uint8(dt)
		resp.DataBits = u.Data.Bits
		n := (int(u.Data.Bits) + 7) / 8
		if n > len(u.Data.Octets) {
			http.Error(w, "IPSC data payload length is invalid", http.StatusBadRequest)
			return
		}
		resp.DataHex = hex.EncodeToString(u.Data.Octets[:n])
		resp.PrivacyHeader = dt == enums.DataTypePIHeader
	}
	writeJSON(w, resp)
}

func voiceLayoutName(layout ipsc.VoiceLayout) string {
	switch layout {
	case ipsc.VoiceLayoutA:
		return "A"
	case ipsc.VoiceLayoutBCDF:
		return "B/C/D/F"
	case ipsc.VoiceLayoutE:
		return "E"
	default:
		return "unknown"
	}
}

// cryptFrames processes AMBE+2 frames in call order. DMR enhanced privacy
// uses a separate RC4 stream for each 18-frame superframe. The final octet
// contains one frame bit; only its most-significant bit is encrypted.
func cryptFrames(frames [][frameBytes]byte, key [5]byte, initialMI uint32) {
	mi := initialMI
	for start := 0; start < len(frames); start += framesPerSuperfrm {
		var rcKey [9]byte
		copy(rcKey[:5], key[:])
		binary.BigEndian.PutUint32(rcKey[5:], mi)
		stream := newARC4(rcKey[:])
		for range arc4DropBytes {
			_ = stream.next()
		}
		stop := min(start+framesPerSuperfrm, len(frames))
		for i := start; i < stop; i++ {
			for j := range frameBytes - 1 {
				frames[i][j] ^= stream.next()
			}
			frames[i][frameBytes-1] ^= stream.next() & 0x80
		}
		mi = nextMessageIndicator(mi)
	}
}

type arc4State struct {
	s    [256]byte
	i, j byte
}

func newARC4(key []byte) *arc4State {
	c := &arc4State{}
	for i := range c.s {
		c.s[i] = byte(i)
	}
	var j byte
	for i := range c.s {
		j += c.s[i] + key[i%len(key)]
		c.s[i], c.s[j] = c.s[j], c.s[i]
	}
	return c
}

func (c *arc4State) next() byte {
	c.i++
	x := c.s[c.i]
	c.j += x
	y := c.s[c.j]
	c.s[c.i], c.s[c.j] = y, x
	return c.s[x+y]
}

func nextMessageIndicator(mi uint32) uint32 {
	for range 32 {
		bit := (mi>>31 ^ mi>>3 ^ mi>>1) & 1
		mi = mi<<1 | bit
	}
	return mi
}

func decodeFrames(in []string) ([][frameBytes]byte, error) {
	if len(in) == 0 || len(in) > maxVoiceFrames {
		return nil, fmt.Errorf("frames must contain from 1 to %d AMBE frames", maxVoiceFrames)
	}
	frames := make([][frameBytes]byte, len(in))
	for i, text := range in {
		b, err := hex.DecodeString(text)
		if err != nil || len(b) != frameBytes {
			return nil, fmt.Errorf("frame %d must be exactly 14 hexadecimal characters (7 bytes)", i)
		}
		copy(frames[i][:], b)
	}
	return frames, nil
}

func encodeFrames(frames [][frameBytes]byte) []string {
	out := make([]string, len(frames))
	for i := range frames {
		out[i] = hex.EncodeToString(frames[i][:])
	}
	return out
}

func encodePIHeader(keyID uint8, mi, target uint32) ([12]byte, error) {
	var out [12]byte
	if target > 0xFFFFFF {
		return out, errors.New("target exceeds 24 bits")
	}
	out[0] = arc4AlgorithmID
	out[1] = motorolaFID
	out[2] = keyID
	binary.BigEndian.PutUint32(out[3:7], mi)
	out[7] = byte(target >> 16)
	out[8] = byte(target >> 8)
	out[9] = byte(target)
	crc := ^crcCCITT(out[:10])
	out[10] = byte(crc>>8) ^ 0x69
	out[11] = byte(crc) ^ 0x69
	return out, nil
}

func decodePIHeader(text string) ([12]byte, error) {
	var pi [12]byte
	b, err := hex.DecodeString(text)
	if err != nil || len(b) != len(pi) {
		return pi, errors.New("pi_header_hex must be exactly 24 hexadecimal characters (12 bytes)")
	}
	copy(pi[:], b)
	want := uint16(pi[10]^0x69)<<8 | uint16(pi[11]^0x69)
	if ^crcCCITT(pi[:10]) != want {
		return pi, errors.New("PI header CRC is invalid")
	}
	return pi, nil
}

// crcCCITT returns the non-inverted CRC-CCITT register used by Motorola's
// DMR PI-header CRC mask, with an initial register of zero.
func crcCCITT(data []byte) uint16 {
	reg := uint16(0)
	for _, b := range data {
		reg ^= uint16(b) << 8
		for range 8 {
			if reg&0x8000 != 0 {
				reg = reg<<1 ^ 0x1021
			} else {
				reg <<= 1
			}
		}
	}
	return reg
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Method != http.MethodPost {
		return errors.New("POST required")
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("request must contain one JSON object")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
