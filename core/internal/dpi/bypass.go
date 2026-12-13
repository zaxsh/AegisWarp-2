package dpi

import (
	"net"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
)

// WriteInitialPayloadWithBypass transmits the first client TCP payload over dst using
// TLS ClientHello SNI fragmentation or HTTP Host header desync according to cfg.
// Non-TLS and non-HTTP protocols are written untouched with zero corruption.
func WriteInitialPayloadWithBypass(dst net.Conn, payload []byte, cfg config.DpiConfig) (applied bool, detectedHost string, err error) {
	return WriteInitialPayloadWithBypassStrategy(dst, payload, cfg, false)
}

// WriteInitialPayloadWithBypassStrategy supports standard (aggressive=false) and multi-chunk
// fine-grained SNI record fragmentation (aggressive=true) for adaptive DPI escalation.
func WriteInitialPayloadWithBypassStrategy(dst net.Conn, payload []byte, cfg config.DpiConfig, aggressive bool) (applied bool, detectedHost string, err error) {
	if len(payload) == 0 {
		return false, "", nil
	}
	if !cfg.Enabled {
		_, err = dst.Write(payload)
		return false, "", err
	}

	var chunks [][]byte

	// 1. Inspect TLS ClientHello (TCP/443 or any TLS port).
	if info, parseErr := ParseClientHello(payload); parseErr == nil {
		detectedHost = info.ServerName
		if aggressive {
			chunks = SplitClientHelloAggressive(payload, info)
		} else if cfg.TlsRecordSplit {
			chunks = SplitClientHelloIntoTLSRecords(payload, info, cfg.SniSplitOffset)
		} else {
			chunks = SplitClientHelloTCPSegments(payload, info, cfg.SniSplitOffset)
		}
		applied = len(chunks) > 1
	} else if cfg.HttpHostDesync && IsHTTPRequest(payload) {
		// 2. Inspect plain HTTP/1.x request.
		detectedHost = ExtractHTTPHost(payload)
		chunks = DesyncHTTPHost(payload)
		applied = len(chunks) > 1
	} else {
		// 3. Unknown / non-TLS / non-HTTP protocol: pass through verbatim.
		_, err = dst.Write(payload)
		return false, "", err
	}

	if nd, ok := dst.(interface{ SetNoDelay(bool) error }); ok {
		// Disable Nagle so each fragmented write flushes immediately in its own TCP segment.
		_ = nd.SetNoDelay(true)
	}

	delay := time.Duration(cfg.SplitChunkDelayMs) * time.Millisecond
	if aggressive && delay < 2*time.Millisecond {
		delay = 2 * time.Millisecond
	}
	for i, chunk := range chunks {
		if len(chunk) == 0 {
			continue
		}
		if _, err := dst.Write(chunk); err != nil {
			return applied, detectedHost, err
		}
		if delay > 0 && i < len(chunks)-1 {
			time.Sleep(delay)
		}
	}
	return applied, detectedHost, nil
}
