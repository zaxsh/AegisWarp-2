package dpi

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"golang.org/x/crypto/hkdf"
)

const (
	quicMinInitialSize = 1200
	quicVersion1       = 0x00000001
	quicVersion2       = 0x6b3343cf
)

var (
	// RFC 9001 Section 5.2 (QUIC v1) and RFC 9369 Section 3.3.1 (QUIC v2) public Initial salts.
	quicV1InitialSalt = []byte{
		0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
		0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
	}
	quicV2InitialSalt = []byte{
		0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
		0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
	}

	ErrNotQUICInitial = errors.New("payload is not a QUIC Initial packet")
)

// IsQUICInitial reports whether payload is a QUIC v1/v2 Long Header Initial packet (RFC 9000 / RFC 9369).
func IsQUICInitial(payload []byte) bool {
	if len(payload) < 16 {
		return false
	}
	first := payload[0]
	// Bit 7 (0x80) = Long Header form; Bit 6 (0x40) = Fixed Bit.
	if (first & 0xC0) != 0xC0 {
		return false
	}
	ver := binary.BigEndian.Uint32(payload[1:5])
	pktType := (first & 0x30) >> 4
	switch ver {
	case quicVersion1:
		return pktType == 0x00 // Initial = 0b00 in QUIC v1
	case quicVersion2:
		return pktType == 0x01 // Initial = 0b01 in QUIC v2
	default:
		// Draft / version negotiation style long header with type 0
		return ver != 0 && pktType == 0x00
	}
}

// QUICAction indicates how Engine C should handle a UDP/443 QUIC Initial packet.
type QUICAction uint8

const (
	QUICActionForward QUICAction = iota
	QUICActionDropFallback
)

// ProcessQUICInitial applies configured QUIC DPI-bypass handling.
//   - DropFallback: deterministically drops the QUIC Initial so browsers instantaneously fall back
//     from HTTP/3 to TCP/443 TLS through the SNI-splitting engine.
//   - PadInitial: pads undersized Initial packets with zero PADDING frames up to >= 1200 bytes.
//   - PassThrough: forwards unchanged.
func ProcessQUICInitial(payload []byte, mode config.QuicHandlingMode) (QUICAction, []byte) {
	if !IsQUICInitial(payload) {
		return QUICActionForward, payload
	}
	switch mode {
	case config.QuicDropFallback:
		return QUICActionDropFallback, nil
	case config.QuicPadInitial:
		if len(payload) >= quicMinInitialSize {
			return QUICActionForward, payload
		}
		padded := make([]byte, quicMinInitialSize)
		copy(padded, payload)
		return QUICActionForward, padded
	default:
		return QUICActionForward, payload
	}
}

// ExtractQUICInitialSNI decrypts a standard QUIC v1 or QUIC v2 Initial packet using the
// public RFC 9001/9369 Initial salt and extracts the TLS 1.3 ClientHello SNI hostname
// from its CRYPTO frame(s) — zero MITM, pure read-only inspection.
func ExtractQUICInitialSNI(pkt []byte) (string, error) {
	frags, maxEnd, err := decryptQUICInitialCryptoFrags(pkt)
	if err != nil {
		return "", err
	}
	cryptoStream := assembleCryptoFrags(frags, maxEnd)
	if len(cryptoStream) < 4 {
		return "", ErrNoSNIExtension
	}
	info, err := ParseClientHelloHandshake(cryptoStream)
	if err != nil {
		return "", err
	}
	return info.ServerName, nil
}

// ExtractQUICInitialSNIMulti decrypts one or more QUIC v1/v2 Initial packets belonging to the
// same handshake (e.g. Post-Quantum X25519MLKEM768 ClientHellos split across 2+ UDP datagrams
// with randomized TLS extension order), reassembles their CRYPTO frames by offset, and
// extracts the TLS 1.3 SNI hostname — zero MITM, pure read-only inspection.
func ExtractQUICInitialSNIMulti(pkts [][]byte) (string, error) {
	if len(pkts) == 0 {
		return "", ErrNotQUICInitial
	}
	if len(pkts) == 1 {
		return ExtractQUICInitialSNI(pkts[0])
	}

	var allFrags []quicCryptoFrag
	maxEnd := 0
	var lastErr error
	decryptedAny := false

	for _, pkt := range pkts {
		frags, end, err := decryptQUICInitialCryptoFrags(pkt)
		if err != nil {
			lastErr = err
			continue
		}
		decryptedAny = true
		if end > maxEnd {
			maxEnd = end
		}
		allFrags = append(allFrags, frags...)
	}
	if !decryptedAny {
		if lastErr != nil {
			return "", lastErr
		}
		return "", ErrNotQUICInitial
	}
	cryptoStream := assembleCryptoFrags(allFrags, maxEnd)
	if len(cryptoStream) < 4 {
		return "", ErrNoSNIExtension
	}
	info, err := ParseClientHelloHandshake(cryptoStream)
	if err != nil {
		return "", err
	}
	return info.ServerName, nil
}

func decryptQUICInitialCryptoFrags(pkt []byte) ([]quicCryptoFrag, int, error) {
	if !IsQUICInitial(pkt) {
		return nil, 0, ErrNotQUICInitial
	}
	ver := binary.BigEndian.Uint32(pkt[1:5])
	var salt []byte
	var keyLabel, ivLabel, hpLabel string
	switch ver {
	case quicVersion1:
		salt = quicV1InitialSalt
		keyLabel, ivLabel, hpLabel = "quic key", "quic iv", "quic hp"
	case quicVersion2:
		salt = quicV2InitialSalt
		keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
	default:
		return nil, 0, ErrNotQUICInitial
	}

	pos := 5
	if pos >= len(pkt) {
		return nil, 0, ErrNotQUICInitial
	}
	dcidLen := int(pkt[pos])
	pos++
	if dcidLen > 20 || pos+dcidLen >= len(pkt) {
		return nil, 0, ErrNotQUICInitial
	}
	dcid := pkt[pos : pos+dcidLen]
	pos += dcidLen

	scidLen := int(pkt[pos])
	pos++
	if scidLen > 20 || pos+scidLen >= len(pkt) {
		return nil, 0, ErrNotQUICInitial
	}
	pos += scidLen

	tokenLen, n := readQUICVarInt(pkt[pos:])
	if n == 0 || uint64(pos+n)+tokenLen > uint64(len(pkt)) {
		return nil, 0, ErrNotQUICInitial
	}
	pos += n + int(tokenLen)

	payloadLen, n := readQUICVarInt(pkt[pos:])
	if n == 0 || payloadLen < 20 || uint64(pos+n)+payloadLen > uint64(len(pkt)) {
		return nil, 0, ErrNotQUICInitial
	}
	pos += n
	pnOffset := pos
	packetEnd := pnOffset + int(payloadLen)

	// RFC 9001 Section 5.4.2: header protection sample starts 4 bytes after pnOffset.
	sampleOffset := pnOffset + 4
	if sampleOffset+16 > packetEnd {
		return nil, 0, ErrNotQUICInitial
	}

	initialSecret := hkdf.Extract(sha256.New, dcid, salt)
	clientSecret, err := hkdfExpandLabel(initialSecret, "client in", 32)
	if err != nil {
		return nil, 0, err
	}
	key, err := hkdfExpandLabel(clientSecret, keyLabel, 16)
	if err != nil {
		return nil, 0, err
	}
	iv, err := hkdfExpandLabel(clientSecret, ivLabel, 12)
	if err != nil {
		return nil, 0, err
	}
	hpKey, err := hkdfExpandLabel(clientSecret, hpLabel, 16)
	if err != nil {
		return nil, 0, err
	}

	hpBlock, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, 0, err
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[sampleOffset:sampleOffset+16])

	// Remove header protection on a local header copy (never mutate caller's buffer!).
	unprotectedFirst := pkt[0] ^ (mask[0] & 0x0f)
	pnLen := int(unprotectedFirst&0x03) + 1
	if pnOffset+pnLen+16 > packetEnd {
		return nil, 0, ErrNotQUICInitial
	}

	aad := make([]byte, pnOffset+pnLen)
	copy(aad, pkt[:pnOffset+pnLen])
	aad[0] = unprotectedFirst
	var pn uint64
	for i := 0; i < pnLen; i++ {
		b := pkt[pnOffset+i] ^ mask[1+i]
		aad[pnOffset+i] = b
		pn = (pn << 8) | uint64(b)
	}

	// Build AEAD nonce = iv XOR left-padded packet number.
	nonce := make([]byte, 12)
	copy(nonce, iv)
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(pn >> (8 * i))
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, 0, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, 0, err
	}
	plaintext, err := aead.Open(nil, nonce, pkt[pnOffset+pnLen:packetEnd], aad)
	if err != nil {
		return nil, 0, err
	}

	frags, maxEnd := extractQUICCryptoFrags(plaintext)
	return frags, maxEnd, nil
}

func readQUICVarInt(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	prefix := b[0] >> 6
	length := 1 << prefix
	if len(b) < length {
		return 0, 0
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < length; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, length
}

func hkdfExpandLabel(secret []byte, label string, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 2+1+len(fullLabel)+1)
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, 0) // empty context

	out := make([]byte, length)
	r := hkdf.Expand(sha256.New, secret, info)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

type quicCryptoFrag struct {
	offset int
	data   []byte
}

// extractQUICCryptoFrags scans decrypted Initial frames and returns all CRYPTO (0x06)
// fragments together with their maximum end offset.
func extractQUICCryptoFrags(frames []byte) ([]quicCryptoFrag, int) {
	var frags []quicCryptoFrag
	maxEnd := 0

	pos := 0
	for pos < len(frames) {
		frameType := frames[pos]
		pos++
		switch frameType {
		case 0x00: // PADDING
			continue
		case 0x01: // PING
			continue
		case 0x06: // CRYPTO
			off, n1 := readQUICVarInt(frames[pos:])
			if n1 == 0 {
				return frags, maxEnd
			}
			pos += n1
			ln, n2 := readQUICVarInt(frames[pos:])
			if n2 == 0 || uint64(pos+n2)+ln > uint64(len(frames)) {
				return frags, maxEnd
			}
			pos += n2
			if off < 16384 && ln <= 16384 {
				end := int(off + ln)
				if end > maxEnd {
					maxEnd = end
				}
				frags = append(frags, quicCryptoFrag{offset: int(off), data: frames[pos : pos+int(ln)]})
			}
			pos += int(ln)
		case 0x02, 0x03: // ACK (not expected in client Initial, stop safely)
			return frags, maxEnd
		default:
			return frags, maxEnd
		}
	}
	return frags, maxEnd
}

func assembleCryptoFrags(frags []quicCryptoFrag, maxEnd int) []byte {
	if len(frags) == 0 || maxEnd <= 0 || maxEnd > 32768 {
		return nil
	}
	if len(frags) == 1 {
		if frags[0].offset != 0 {
			return nil
		}
		return frags[0].data
	}
	out := make([]byte, maxEnd)
	covered := make([]bool, maxEnd)
	for _, f := range frags {
		if f.offset < 0 || f.offset >= maxEnd {
			continue
		}
		n := copy(out[f.offset:], f.data)
		for i := 0; i < n; i++ {
			covered[f.offset+i] = true
		}
	}
	// Only return the contiguous prefix starting at offset 0 so split Post-Quantum ML-KEM
	// QUIC Initial packets never turn unreceived gaps into fake NUL bytes inside SNI!
	contiguous := 0
	for contiguous < maxEnd && covered[contiguous] {
		contiguous++
	}
	if contiguous == 0 {
		return nil
	}
	return out[:contiguous]
}
