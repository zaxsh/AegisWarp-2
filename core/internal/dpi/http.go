package dpi

import (
	"bytes"
	"strings"
)

var httpMethodPrefixes = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("HEAD "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("OPTIONS "),
	[]byte("PATCH "),
	[]byte("CONNECT "),
}

// IsHTTPRequest performs a conservative check to avoid touching non-HTTP binary protocols.
func IsHTTPRequest(data []byte) bool {
	if len(data) < 16 {
		return false
	}
	for _, m := range httpMethodPrefixes {
		if bytes.HasPrefix(data, m) {
			return bytes.Contains(data, []byte("HTTP/1."))
		}
	}
	return false
}

// ExtractHTTPHost extracts the Host header value from a plain HTTP/1.x request.
func ExtractHTTPHost(data []byte) string {
	if !IsHTTPRequest(data) {
		return ""
	}
	headerEnd := bytes.Index(data, []byte("\r\n\r\n"))
	scope := data
	if headerEnd > 0 {
		scope = data[:headerEnd]
	}
	lines := bytes.Split(scope, []byte("\r\n"))
	for _, line := range lines[1:] {
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(string(line[:colon])), "host") {
			host := strings.TrimSpace(string(line[colon+1:]))
			if idx := strings.LastIndexByte(host, ':'); idx > 0 && !strings.Contains(host, "]") {
				host = host[:idx]
			}
			return strings.ToLower(host)
		}
	}
	return ""
}

// DesyncHTTPHost mutates the "Host:" header casing to "hOsT:" (RFC 9110 header names are
// case-insensitive) and returns TCP segments split directly inside the Host header value.
// Non-HTTP payloads are returned untouched as a single chunk.
func DesyncHTTPHost(data []byte) [][]byte {
	if !IsHTTPRequest(data) {
		return [][]byte{data}
	}
	out := make([]byte, len(data))
	copy(out, data)

	headerEnd := bytes.Index(out, []byte("\r\n\r\n"))
	if headerEnd < 0 {
		headerEnd = len(out)
	}

	// Find "\r\nHost:" case-insensitively inside headers.
	lower := bytes.ToLower(out[:headerEnd])
	marker := []byte("\r\nhost:")
	idx := bytes.Index(lower, marker)
	if idx < 0 {
		return [][]byte{out}
	}

	// Rewrite "Host" -> "hOsT" in-place (identical byte length, 100% RFC-compliant).
	copy(out[idx+2:idx+6], []byte("hOsT"))

	// Locate host value bounds and split mid-hostname across TCP writes.
	valStart := idx + len(marker)
	for valStart < headerEnd && out[valStart] == ' ' {
		valStart++
	}
	lineEndRel := bytes.Index(out[valStart:headerEnd], []byte("\r\n"))
	valEnd := headerEnd
	if lineEndRel >= 0 {
		valEnd = valStart + lineEndRel
	}
	if valEnd-valStart < 2 {
		return [][]byte{out[:idx+4], out[idx+4:]}
	}
	mid := valStart + (valEnd-valStart)/2
	return [][]byte{
		out[:idx+4],
		out[idx+4 : mid],
		out[mid:],
	}
}
