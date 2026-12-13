package dpi

import (
	"encoding/binary"
	"errors"
)

const (
	tlsContentTypeHandshake = 0x16
	tlsHandshakeClientHello = 0x01
	tlsExtServerName        = 0x0000
	tlsRecordHeaderLen      = 5
)

var (
	ErrNotTLSClientHello = errors.New("payload is not a TLS ClientHello record")
	ErrNoSNIExtension    = errors.New("TLS ClientHello contains no SNI extension")
)

// ClientHelloInfo holds parsed metadata and exact byte offsets of the SNI hostname
// inside the raw TCP ClientHello buffer.
type ClientHelloInfo struct {
	ServerName     string
	SNIStartOffset int // Inclusive byte offset in raw buffer where hostname begins
	SNIEndOffset   int // Exclusive byte offset in raw buffer where hostname ends
	RecordLen      int // Total byte length of the first TLS record (header + payload)
	MajorVersion   byte
	MinorVersion   byte
}

// ParseClientHello inspects raw TCP bytes for a TLS 1.0–1.3 ClientHello record
// and locates the exact byte range of the SNI server_name hostname.
func ParseClientHello(data []byte) (ClientHelloInfo, error) {
	if len(data) < tlsRecordHeaderLen+4 {
		return ClientHelloInfo{}, ErrNotTLSClientHello
	}
	if data[0] != tlsContentTypeHandshake || data[1] != 0x03 || data[2] > 0x04 {
		return ClientHelloInfo{}, ErrNotTLSClientHello
	}
	recPayloadLen := int(binary.BigEndian.Uint16(data[3:5]))
	totalRecLen := tlsRecordHeaderLen + recPayloadLen
	if recPayloadLen < 4 || len(data) < totalRecLen {
		return ClientHelloInfo{}, ErrNotTLSClientHello
	}

	// Handshake header inside TLS record payload.
	info, err := parseClientHelloHandshake(data[tlsRecordHeaderLen:totalRecLen], tlsRecordHeaderLen)
	if err != nil {
		return ClientHelloInfo{}, err
	}
	info.RecordLen = totalRecLen
	info.MajorVersion = data[1]
	info.MinorVersion = data[2]
	return info, nil
}

// ParseClientHelloHandshake inspects raw TLS handshake bytes (starting at handshake type 0x01,
// without the 5-byte TLS record header — e.g. from a QUIC CRYPTO frame) and extracts the SNI.
func ParseClientHelloHandshake(hs []byte) (ClientHelloInfo, error) {
	return parseClientHelloHandshake(hs, 0)
}

func parseClientHelloHandshake(data []byte, baseOffset int) (ClientHelloInfo, error) {
	if len(data) < 4 {
		return ClientHelloInfo{}, ErrNotTLSClientHello
	}
	pos := 0
	if data[pos] != tlsHandshakeClientHello {
		return ClientHelloInfo{}, ErrNotTLSClientHello
	}
	hsLen := int(data[pos+1])<<16 | int(data[pos+2])<<8 | int(data[pos+3])
	pos += 4
	hsEnd := pos + hsLen
	if hsEnd > len(data) {
		hsEnd = len(data)
	}

	// ClientHello body: legacy_version (2) + random (32) = 34 bytes.
	if pos+34 > hsEnd {
		return ClientHelloInfo{}, ErrNotTLSClientHello
	}
	pos += 34

	// legacy_session_id: 1-byte length + bytes.
	if pos+1 > hsEnd {
		return ClientHelloInfo{}, ErrNotTLSClientHello
	}
	sessLen := int(data[pos])
	pos += 1 + sessLen
	if pos+2 > hsEnd {
		return ClientHelloInfo{}, ErrNotTLSClientHello
	}

	// cipher_suites: 2-byte length + bytes.
	cipherLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + cipherLen
	if pos+1 > hsEnd {
		return ClientHelloInfo{}, ErrNotTLSClientHello
	}

	// legacy_compression_methods: 1-byte length + bytes.
	compLen := int(data[pos])
	pos += 1 + compLen
	if pos+2 > hsEnd {
		return ClientHelloInfo{}, ErrNoSNIExtension
	}

	// extensions: 2-byte length + extension list.
	extTotalLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotalLen
	if extEnd > hsEnd {
		extEnd = hsEnd
	}

	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == tlsExtServerName {
			// ServerNameList: 2-byte list len + (1-byte name_type + 2-byte host len + host)
			sPos := pos
			if sPos+2 > pos+extLen {
				break
			}
			listLen := int(binary.BigEndian.Uint16(data[sPos : sPos+2]))
			sPos += 2
			listEnd := sPos + listLen
			if listEnd > pos+extLen {
				listEnd = pos + extLen
			}
			for sPos+3 <= listEnd {
				nameType := data[sPos]
				nameLen := int(binary.BigEndian.Uint16(data[sPos+1 : sPos+3]))
				sPos += 3
				if sPos+nameLen > listEnd {
					break
				}
				if nameType == 0x00 && nameLen > 0 {
					hostBytes := data[sPos : sPos+nameLen]
					if !isValidSNIHostname(hostBytes) {
						return ClientHelloInfo{}, ErrNoSNIExtension
					}
					return ClientHelloInfo{
						ServerName:     string(hostBytes),
						SNIStartOffset: baseOffset + sPos,
						SNIEndOffset:   baseOffset + sPos + nameLen,
					}, nil
				}
				sPos += nameLen
			}
		}
		pos += extLen
	}
	return ClientHelloInfo{}, ErrNoSNIExtension
}

func isValidSNIHostname(b []byte) bool {
	if len(b) == 0 || len(b) > 255 {
		return false
	}
	for _, c := range b {
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

// SplitClientHelloIntoTLSRecords reframes a single TLS ClientHello record into multiple valid
// TLS handshake records (0x16 0x03 0x01 <len>) split strictly across the SNI hostname so that
// no single TLS record contains the intact SNI string while standard TLS stacks reassemble cleanly.
func SplitClientHelloIntoTLSRecords(data []byte, info ClientHelloInfo, customOffset int) [][]byte {
	if info.RecordLen <= tlsRecordHeaderLen || info.RecordLen > len(data) {
		return [][]byte{data}
	}
	payload := data[tlsRecordHeaderLen:info.RecordLen]
	trailing := data[info.RecordLen:]

	// Compute split point inside payload relative to the start of the TLS record payload.
	sniRelStart := info.SNIStartOffset - tlsRecordHeaderLen
	sniRelEnd := info.SNIEndOffset - tlsRecordHeaderLen
	if sniRelStart < 0 || sniRelEnd > len(payload) || sniRelEnd <= sniRelStart {
		return [][]byte{data}
	}

	splitIdx := sniRelStart + (sniRelEnd-sniRelStart)/2
	if customOffset > 0 && sniRelStart+customOffset < sniRelEnd {
		splitIdx = sniRelStart + customOffset
	}
	if splitIdx <= 1 {
		splitIdx = sniRelStart + 1
	}
	if splitIdx >= len(payload) {
		return [][]byte{data}
	}

	// Emit 3 valid TLS handshake records:
	//   Record 1: first 2 bytes of handshake payload (breaks DPI single-packet header heuristics)
	//   Record 2: bytes [2 : splitIdx] (first half of SNI)
	//   Record 3: bytes [splitIdx :] (second half of SNI + remaining extensions)
	// Any trailing records in the buffer follow unmodified.
	firstCut := 2
	if firstCut >= splitIdx {
		firstCut = 1
	}

	makeRec := func(chunk []byte) []byte {
		rec := make([]byte, tlsRecordHeaderLen+len(chunk))
		rec[0] = tlsContentTypeHandshake
		rec[1] = info.MajorVersion
		rec[2] = info.MinorVersion
		binary.BigEndian.PutUint16(rec[3:5], uint16(len(chunk)))
		copy(rec[tlsRecordHeaderLen:], chunk)
		return rec
	}

	parts := [][]byte{
		makeRec(payload[:firstCut]),
		makeRec(payload[firstCut:splitIdx]),
		makeRec(payload[splitIdx:]),
	}
	if len(trailing) > 0 {
		tCopy := make([]byte, len(trailing))
		copy(tCopy, trailing)
		parts = append(parts, tCopy)
	}
	return parts
}

// SplitClientHelloTCPSegments splits raw ClientHello bytes directly into multiple TCP write chunks
// (first 2 bytes, up to mid-SNI, remainder) without modifying TLS record framing.
func SplitClientHelloTCPSegments(data []byte, info ClientHelloInfo, customOffset int) [][]byte {
	if info.SNIEndOffset <= info.SNIStartOffset || info.SNIEndOffset > len(data) {
		return [][]byte{data}
	}
	splitPos := info.SNIStartOffset + (info.SNIEndOffset-info.SNIStartOffset)/2
	if customOffset > 0 && info.SNIStartOffset+customOffset < info.SNIEndOffset {
		splitPos = info.SNIStartOffset + customOffset
	}
	if splitPos <= 2 || splitPos >= len(data) {
		return [][]byte{data}
	}
	return [][]byte{
		data[:2],
		data[2:splitPos],
		data[splitPos:],
	}
}

// SplitClientHelloAggressive reframes a TLS ClientHello into fine-grained valid TLS handshake
// records slicing the SNI hostname into 2-byte chunks to defeat stateful DPI middleboxes that
// tolerate a single mid-SNI split.
func SplitClientHelloAggressive(data []byte, info ClientHelloInfo) [][]byte {
	if info.RecordLen <= tlsRecordHeaderLen || info.RecordLen > len(data) {
		return SplitClientHelloTCPSegments(data, info, 1)
	}
	payload := data[tlsRecordHeaderLen:info.RecordLen]
	trailing := data[info.RecordLen:]
	sniRelStart := info.SNIStartOffset - tlsRecordHeaderLen
	sniRelEnd := info.SNIEndOffset - tlsRecordHeaderLen
	if sniRelStart < 0 || sniRelEnd > len(payload) || sniRelEnd <= sniRelStart {
		return [][]byte{data}
	}

	makeRec := func(chunk []byte) []byte {
		rec := make([]byte, tlsRecordHeaderLen+len(chunk))
		rec[0] = tlsContentTypeHandshake
		rec[1] = info.MajorVersion
		rec[2] = info.MinorVersion
		binary.BigEndian.PutUint16(rec[3:5], uint16(len(chunk)))
		copy(rec[tlsRecordHeaderLen:], chunk)
		return rec
	}

	parts := make([][]byte, 0, 8)
	// First 1-byte record breaks single-packet ClientHello header parsers.
	if sniRelStart > 1 {
		parts = append(parts, makeRec(payload[:1]))
		parts = append(parts, makeRec(payload[1:sniRelStart]))
	} else if sniRelStart > 0 {
		parts = append(parts, makeRec(payload[:sniRelStart]))
	}

	// Slice SNI into small 2-byte TLS records (capped at 6 segments to keep handshake fast).
	sniLen := sniRelEnd - sniRelStart
	step := 2
	if sniLen > 12 {
		step = (sniLen + 5) / 6
	}
	for pos := sniRelStart; pos < sniRelEnd; pos += step {
		end := pos + step
		if end > sniRelEnd {
			end = sniRelEnd
		}
		parts = append(parts, makeRec(payload[pos:end]))
	}

	if sniRelEnd < len(payload) {
		parts = append(parts, makeRec(payload[sniRelEnd:]))
	}
	if len(trailing) > 0 {
		tCopy := make([]byte, len(trailing))
		copy(tCopy, trailing)
		parts = append(parts, tCopy)
	}
	return parts
}
