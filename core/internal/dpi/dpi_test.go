package dpi

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/quic-go/quic-go"
	"golang.org/x/crypto/hkdf"
)

// recordingConn captures each individual Write() slice on the wire so tests can prove
// that no single segment/record contains the full intact SNI string.
type recordingConn struct {
	net.Conn
	writes [][]byte
}

func (r *recordingConn) Write(p []byte) (int, error) {
	cp := make([]byte, len(p))
	copy(cp, p)
	r.writes = append(r.writes, cp)
	return r.Conn.Write(p)
}

func makeSelfSignedCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func TestTLS13ClientHelloSNIFragmentationAndFullHandshakeReassembly(t *testing.T) {
	const targetSNI = "restricted-streaming.example.test"
	cert := makeSelfSignedCert(t, targetSNI)

	// Real TLS 1.3 loopback server verifying intact handshake reassembly!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	serverErr := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer raw.Close()
		srv := tls.Server(raw, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
		})
		if err := srv.Handshake(); err != nil {
			serverErr <- err
			return
		}
		if srv.ConnectionState().ServerName != targetSNI {
			serverErr <- io.ErrUnexpectedEOF
			return
		}
		_, _ = srv.Write([]byte("OK-TLS13"))
		serverErr <- nil
	}()

	// Local transparent DPI-bypass proxy between TLS client and TLS 1.3 server.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	defer proxyLn.Close()

	var capturedWrites [][]byte
	proxyDone := make(chan error, 1)

	go func() {
		clientSide, err := proxyLn.Accept()
		if err != nil {
			proxyDone <- err
			return
		}
		defer clientSide.Close()

		upstreamRaw, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			proxyDone <- err
			return
		}
		defer upstreamRaw.Close()

		rec := &recordingConn{Conn: upstreamRaw}

		buf := make([]byte, 4096)
		n, err := clientSide.Read(buf)
		if err != nil {
			proxyDone <- err
			return
		}
		cfg := config.DpiConfig{
			Enabled:           true,
			TlsRecordSplit:    true,
			SplitChunkDelayMs: 1,
		}
		applied, sni, err := WriteInitialPayloadWithBypass(rec, buf[:n], cfg)
		capturedWrites = rec.writes
		if err != nil {
			proxyDone <- err
			return
		}
		if !applied || sni != targetSNI {
			proxyDone <- io.ErrShortWrite
			return
		}

		// Relay remainder of TLS 1.3 handshake and app data bidirectionally.
		errCh := make(chan error, 2)
		go func() { _, e := io.Copy(upstreamRaw, clientSide); errCh <- e }()
		go func() { _, e := io.Copy(clientSide, upstreamRaw); errCh <- e }()
		<-errCh
		proxyDone <- nil
	}()

	// Run real Go TLS 1.3 client through the DPI-bypass proxy!
	rawClient, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	tlsClient := tls.Client(rawClient, &tls.Config{
		ServerName:         targetSNI,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
	})
	if err := tlsClient.Handshake(); err != nil {
		t.Fatalf("TLS 1.3 handshake failed after SNI record fragmentation: %v", err)
	}
	reply := make([]byte, 8)
	if _, err := io.ReadFull(tlsClient, reply); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	_ = tlsClient.Close()

	if string(reply) != "OK-TLS13" {
		t.Fatalf("unexpected reply %q", reply)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("TLS server error: %v", err)
	}
	<-proxyDone

	// Byte-level invariant: multiple writes occurred AND NO single segment contained the intact SNI!
	if len(capturedWrites) < 3 {
		t.Fatalf("expected >=3 fragmented TLS record writes, got %d", len(capturedWrites))
	}
	for i, w := range capturedWrites {
		if bytes.Contains(w, []byte(targetSNI)) {
			t.Fatalf("segment[%d] contained intact SNI %q; fragmentation failed", i, targetSNI)
		}
	}
}

func TestHTTPHostDesyncAndNonHTTPPassthrough(t *testing.T) {
	req := []byte("GET /video HTTP/1.1\r\nHost: blocked-portal.example.org\r\nUser-Agent: test\r\n\r\n")
	if host := ExtractHTTPHost(req); host != "blocked-portal.example.org" {
		t.Fatalf("unexpected extracted host %q", host)
	}
	chunks := DesyncHTTPHost(req)
	if len(chunks) != 3 {
		t.Fatalf("expected 3 HTTP chunks, got %d", len(chunks))
	}
	for i, c := range chunks {
		if bytes.Contains(c, []byte("blocked-portal.example.org")) {
			t.Fatalf("chunk[%d] still contains intact Host value", i)
		}
	}
	reassembled := bytes.Join(chunks, nil)
	if !strings.Contains(string(reassembled), "\r\nhOsT: blocked-portal.example.org\r\n") {
		t.Fatalf("expected RFC-compliant mixed-case Host header, got %q", string(reassembled))
	}

	// Non-HTTP binary payload (e.g., SSH banner) must pass through untouched!
	ssh := []byte("SSH-2.0-OpenSSH_9.6\r\n")
	if IsHTTPRequest(ssh) {
		t.Fatal("SSH banner misidentified as HTTP")
	}
	out := DesyncHTTPHost(ssh)
	if len(out) != 1 || !bytes.Equal(out[0], ssh) {
		t.Fatal("non-HTTP payload was altered!")
	}
}

func TestQUICInitialDropFallbackAndPadding(t *testing.T) {
	// Construct a minimal QUIC v1 Long Header Initial packet.
	pkt := make([]byte, 64)
	pkt[0] = 0xC3 // Long header (0x80) | Fixed bit (0x40) | Initial type (0x00) | PN len bits
	binary.BigEndian.PutUint32(pkt[1:5], quicVersion1)

	if !IsQUICInitial(pkt) {
		t.Fatal("failed to detect QUIC v1 Initial packet")
	}

	action, out := ProcessQUICInitial(pkt, config.QuicDropFallback)
	if action != QUICActionDropFallback || out != nil {
		t.Fatalf("expected DropFallback action, got %v / %d bytes", action, len(out))
	}

	action, padded := ProcessQUICInitial(pkt, config.QuicPadInitial)
	if action != QUICActionForward || len(padded) != quicMinInitialSize {
		t.Fatalf("expected PadInitial to 1200 bytes, got action=%v len=%d", action, len(padded))
	}

	// Short header / non-QUIC UDP packet must pass through untouched.
	nonQuic := []byte{0x40, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}
	if IsQUICInitial(nonQuic) {
		t.Fatal("short-header packet misclassified as QUIC Initial")
	}
}

func TestExtractQUICInitialSNIFromRealQuicGoPacket(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()

	captured := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 4096)
		_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, rErr := pc.ReadFrom(buf)
		if rErr == nil && n > 0 {
			cp := make([]byte, n)
			copy(cp, buf[:n])
			captured <- cp
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, _ = quic.DialAddr(ctx, pc.LocalAddr().String(), &tls.Config{
		ServerName:         "www.youtube.com",
		NextProtos:         []string{"h3"},
		InsecureSkipVerify: true,
	}, &quic.Config{HandshakeIdleTimeout: 250 * time.Millisecond})

	select {
	case pkt := <-captured:
		sni, sErr := ExtractQUICInitialSNI(pkt)
		if sErr != nil {
			t.Fatalf("ExtractQUICInitialSNI failed on real quic-go Initial packet: %v", sErr)
		}
		if sni != "www.youtube.com" {
			t.Fatalf("expected SNI www.youtube.com, got %q", sni)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out capturing real QUIC Initial packet")
	}
}

func TestAggressiveTLSClientHelloFragmentationReassemblesCleanly(t *testing.T) {
	const targetSNI = "aggressive-dpi.example.test"
	cert := makeSelfSignedCert(t, targetSNI)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	srvErr := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		defer raw.Close()
		srv := tls.Server(raw, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
		})
		if err := srv.Handshake(); err != nil {
			srvErr <- err
			return
		}
		_, _ = srv.Write([]byte("OK-AGG"))
		srvErr <- nil
	}()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	defer proxyLn.Close()

	var captured [][]byte
	proxyDone := make(chan error, 1)
	go func() {
		cs, err := proxyLn.Accept()
		if err != nil {
			proxyDone <- err
			return
		}
		defer cs.Close()
		up, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			proxyDone <- err
			return
		}
		defer up.Close()
		rec := &recordingConn{Conn: up}
		buf := make([]byte, 4096)
		n, err := cs.Read(buf)
		if err != nil {
			proxyDone <- err
			return
		}
		cfg := config.DpiConfig{Enabled: true, TlsRecordSplit: true, SplitChunkDelayMs: 0}
		applied, sni, err := WriteInitialPayloadWithBypassStrategy(rec, buf[:n], cfg, true)
		captured = rec.writes
		if err != nil || !applied || sni != targetSNI {
			proxyDone <- io.ErrShortWrite
			return
		}
		go io.Copy(up, cs)
		_, _ = io.Copy(cs, up)
		proxyDone <- nil
	}()

	rawC, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	tc := tls.Client(rawC, &tls.Config{ServerName: targetSNI, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("aggressive TLS 1.3 handshake failed: %v", err)
	}
	reply := make([]byte, 6)
	if _, err := io.ReadFull(tc, reply); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	_ = tc.Close()
	if string(reply) != "OK-AGG" {
		t.Fatalf("unexpected reply %q", reply)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("server error: %v", err)
	}
	<-proxyDone

	// Aggressive mode must emit 1-byte first record + multi-slice 2-byte SNI records (>=6 total writes).
	if len(captured) < 6 {
		t.Fatalf("expected >=6 aggressive fragmented TLS records, got %d", len(captured))
	}
	if len(captured[0]) != 6 { // 5-byte TLS record header + 1-byte payload
		t.Fatalf("expected 1-byte initial TLS record (6 wire bytes), got %d bytes", len(captured[0]))
	}
}

func TestQUICFragmentGapAndNullByteSNIRejected(t *testing.T) {
	// Reproduce split ML-KEM QUIC Initial packet with a missing middle CRYPTO gap:
	// assembleCryptoFrags MUST NOT zero-fill holes into fake NUL bytes!
	frags := []quicCryptoFrag{
		{offset: 0, data: []byte{0x01, 0x00, 0x00, 0x50, 0x03, 0x03}},
		{offset: 20, data: []byte("www.youtube.com")},
	}
	assembled := assembleCryptoFrags(frags, 35)
	if len(assembled) != 6 {
		t.Fatalf("expected contiguous prefix of 6 bytes (stopping before offset-6..20 gap), got %d bytes: %x", len(assembled), assembled)
	}

	// Build a TLS ClientHello handshake whose SNI contains NUL bytes ("ww\x00\x00\x00\x00")
	// and verify ParseClientHelloHandshake rejects it instead of polluting Domain Inspector.
	badSNI := "ww\x00\x00\x00\x00\x00\x00"
	sniExtBodyLen := 2 + 1 + 2 + len(badSNI)
	extsLen := 4 + sniExtBodyLen
	bodyLen := 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extsLen
	hs := make([]byte, 4+bodyLen)
	hs[0] = 0x01
	hs[1] = byte(bodyLen >> 16)
	hs[2] = byte(bodyLen >> 8)
	hs[3] = byte(bodyLen)
	pos := 4
	hs[pos], hs[pos+1] = 0x03, 0x03
	pos += 34
	hs[pos] = 0
	pos++
	binary.BigEndian.PutUint16(hs[pos:pos+2], 2)
	pos += 4
	hs[pos] = 1
	pos += 2
	binary.BigEndian.PutUint16(hs[pos:pos+2], uint16(extsLen))
	pos += 2
	binary.BigEndian.PutUint16(hs[pos:pos+2], 0x0000)
	binary.BigEndian.PutUint16(hs[pos+2:pos+4], uint16(sniExtBodyLen))
	pos += 4
	binary.BigEndian.PutUint16(hs[pos:pos+2], uint16(1+2+len(badSNI)))
	pos += 2
	hs[pos] = 0x00
	pos++
	binary.BigEndian.PutUint16(hs[pos:pos+2], uint16(len(badSNI)))
	pos += 2
	copy(hs[pos:], badSNI)

	if info, err := ParseClientHelloHandshake(hs); err == nil {
		t.Fatalf("expected NUL-corrupted SNI to be rejected, got %q", info.ServerName)
	}
}

func buildTestQUICV1InitialPacket(t *testing.T, dcid []byte, pn uint32, cryptoOffset int, cryptoChunk []byte) []byte {
	t.Helper()

	var plaintext bytes.Buffer
	plaintext.WriteByte(0x06) // CRYPTO frame
	writeTestQUICVarInt(&plaintext, uint64(cryptoOffset))
	writeTestQUICVarInt(&plaintext, uint64(len(cryptoChunk)))
	plaintext.Write(cryptoChunk)
	for plaintext.Len() < 32 {
		plaintext.WriteByte(0x00) // PADDING
	}

	initialSecret := hkdf.Extract(sha256.New, dcid, quicV1InitialSalt)
	clientSecret, err := hkdfExpandLabel(initialSecret, "client in", 32)
	if err != nil {
		t.Fatalf("hkdf client in: %v", err)
	}
	key, _ := hkdfExpandLabel(clientSecret, "quic key", 16)
	iv, _ := hkdfExpandLabel(clientSecret, "quic iv", 12)
	hpKey, _ := hkdfExpandLabel(clientSecret, "quic hp", 16)

	pnLen := 2
	payloadLen := pnLen + plaintext.Len() + 16 // PN + ciphertext + 16-byte GCM tag

	var hdr bytes.Buffer
	hdr.WriteByte(0xC0 | byte(pnLen-1)) // Long Header | Fixed | Initial | PN len
	_ = binary.Write(&hdr, binary.BigEndian, uint32(quicVersion1))
	hdr.WriteByte(byte(len(dcid)))
	hdr.Write(dcid)
	hdr.WriteByte(0) // SCID len
	hdr.WriteByte(0) // Token len
	writeTestQUICVarInt(&hdr, uint64(payloadLen))
	pnOffset := hdr.Len()
	hdr.WriteByte(byte(pn >> 8))
	hdr.WriteByte(byte(pn))

	aad := hdr.Bytes()
	nonce := make([]byte, 12)
	copy(nonce, iv)
	nonce[10] ^= byte(pn >> 8)
	nonce[11] ^= byte(pn)

	blk, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(blk)
	ct := aead.Seal(nil, nonce, plaintext.Bytes(), aad)

	pkt := make([]byte, len(aad)+len(ct))
	copy(pkt, aad)
	copy(pkt[len(aad):], ct)

	// Apply RFC 9001 header protection using sample at pnOffset+4.
	hpBlk, _ := aes.NewCipher(hpKey)
	var mask [16]byte
	hpBlk.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		pkt[pnOffset+i] ^= mask[1+i]
	}
	return pkt
}

func writeTestQUICVarInt(buf *bytes.Buffer, v uint64) {
	switch {
	case v < 64:
		buf.WriteByte(byte(v))
	case v < 16384:
		buf.WriteByte(byte(0x40 | (v >> 8)))
		buf.WriteByte(byte(v))
	default:
		buf.WriteByte(byte(0x80 | (v >> 24)))
		buf.WriteByte(byte(v >> 16))
		buf.WriteByte(byte(v >> 8))
		buf.WriteByte(byte(v))
	}
}

func TestExtractQUICInitialSNIMultiSplitClientHello(t *testing.T) {
	// Build a valid TLS 1.3 ClientHello handshake where a 1200-byte dummy key_share extension
	// precedes SNI (simulating Chrome X25519MLKEM768 + TLS extension permutation).
	const wantSNI = "www.youtube.com"
	dummyKeyShareLen := 1200
	sniBodyLen := 2 + 1 + 2 + len(wantSNI)
	extsLen := (4 + dummyKeyShareLen) + (4 + sniBodyLen)
	bodyLen := 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extsLen
	hs := make([]byte, 4+bodyLen)
	hs[0] = 0x01
	hs[1] = byte(bodyLen >> 16)
	hs[2] = byte(bodyLen >> 8)
	hs[3] = byte(bodyLen)
	pos := 4
	hs[pos], hs[pos+1] = 0x03, 0x03
	pos += 34
	hs[pos] = 0
	pos++
	binary.BigEndian.PutUint16(hs[pos:pos+2], 2)
	pos += 4
	hs[pos] = 1
	pos += 2
	binary.BigEndian.PutUint16(hs[pos:pos+2], uint16(extsLen))
	pos += 2
	// Extension 1: huge key_share (0x0033) pushing SNI past the 1st QUIC Initial datagram!
	binary.BigEndian.PutUint16(hs[pos:pos+2], 0x0033)
	binary.BigEndian.PutUint16(hs[pos+2:pos+4], uint16(dummyKeyShareLen))
	pos += 4 + dummyKeyShareLen
	// Extension 2: server_name (0x0000)
	binary.BigEndian.PutUint16(hs[pos:pos+2], 0x0000)
	binary.BigEndian.PutUint16(hs[pos+2:pos+4], uint16(sniBodyLen))
	pos += 4
	binary.BigEndian.PutUint16(hs[pos:pos+2], uint16(1+2+len(wantSNI)))
	pos += 2
	hs[pos] = 0x00
	pos++
	binary.BigEndian.PutUint16(hs[pos:pos+2], uint16(len(wantSNI)))
	pos += 2
	copy(hs[pos:], wantSNI)

	splitAt := 1100
	dcid := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}
	pkt1 := buildTestQUICV1InitialPacket(t, dcid, 1, 0, hs[:splitAt])
	pkt2 := buildTestQUICV1InitialPacket(t, dcid, 2, splitAt, hs[splitAt:])

	if _, err := ExtractQUICInitialSNI(pkt1); err == nil {
		t.Fatal("expected single truncated QUIC Initial packet to fail SNI extraction")
	}
	got, err := ExtractQUICInitialSNIMulti([][]byte{pkt1, pkt2})
	if err != nil {
		t.Fatalf("ExtractQUICInitialSNIMulti failed on split ML-KEM ClientHello: %v", err)
	}
	if got != wantSNI {
		t.Fatalf("expected SNI %q, got %q", wantSNI, got)
	}
}
