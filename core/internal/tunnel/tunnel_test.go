//go:build windows

package tunnel

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

func TestParseBYOWireGuardAndAmneziaWGConf(t *testing.T) {
	priv, pub, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatalf("GenerateX25519Keypair: %v", err)
	}

	raw := `
[Interface]
PrivateKey = ` + priv + `
Address = 10.77.0.2/32, fd00::2/128
DNS = 1.1.1.1, 9.9.9.9
MTU = 1380
Jc = 5
Jmin = 40
Jmax = 80
S1 = 12
S2 = 24
H1 = 111111
H2 = 222222
H3 = 333333
H4 = 444444

[Peer]
PublicKey = ` + pub + `
Endpoint = 198.51.100.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`
	cfg, err := ParseWireGuardConf(raw)
	if err != nil {
		t.Fatalf("ParseWireGuardConf: %v", err)
	}
	if cfg.MTU != 1380 || !cfg.Obfuscation.Enabled || cfg.Obfuscation.Jc != 5 || cfg.Obfuscation.H1 != 111111 {
		t.Fatalf("unexpected parsed AmneziaWG config: %+v", cfg)
	}
	uapi, err := cfg.ToWireGuardUAPI("")
	if err != nil {
		t.Fatalf("ToWireGuardUAPI: %v", err)
	}
	if !strings.Contains(uapi, "endpoint=198.51.100.10:51820") || !strings.Contains(uapi, "private_key=") {
		t.Fatalf("unexpected UAPI output:\n%s", uapi)
	}
}

func TestWarpDPAPIProvisioningAndCorruptionRecovery(t *testing.T) {
	_, peerPub, _ := GenerateX25519Keypair()
	regCalls := 0
	mockAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		regCalls++
		resp := map[string]any{
			"id":    "anon-dev-1",
			"token": "ephemeral-tok",
			"config": map[string]any{
				"client_id": "AQID",
				"interface": map[string]any{
					"addresses": map[string]any{"v4": "172.16.0.2", "v6": "2606:4700:110::2"},
				},
				"peers": []map[string]any{
					{
						"public_key": peerPub,
						"endpoint":   map[string]any{"v4": "162.159.192.1:2408"},
					},
				},
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer mockAPI.Close()

	dir := t.TempDir()
	reg := NewWarpRegistrar(dir, false, nil, nil)
	reg.APIURL = mockAPI.URL

	id1, err := reg.LoadOrRegister(context.Background())
	if err != nil {
		t.Fatalf("LoadOrRegister #1: %v", err)
	}
	if regCalls != 1 || id1.ClientIPv4 != "172.16.0.2" {
		t.Fatalf("unexpected registration #1: calls=%d id=%+v", regCalls, id1)
	}

	// Second call must read from DPAPI sealed file without calling network API again.
	id2, err := reg.LoadOrRegister(context.Background())
	if err != nil {
		t.Fatalf("LoadOrRegister #2: %v", err)
	}
	if regCalls != 1 || id2.PrivateKey != id1.PrivateKey {
		t.Fatalf("expected cached DPAPI identity, got calls=%d", regCalls)
	}

	// Corrupt sealed file -> must automatically recover and re-register cleanly!
	if err := os.WriteFile(filepath.Join(dir, "warp_identity.sealed"), []byte("corrupt-blob"), 0o600); err != nil {
		t.Fatalf("corrupt write: %v", err)
	}
	id3, err := reg.LoadOrRegister(context.Background())
	if err != nil {
		t.Fatalf("LoadOrRegister after corruption: %v", err)
	}
	if regCalls != 2 || id3.PrivateKey == id1.PrivateKey {
		t.Fatalf("expected clean re-registration after corruption: calls=%d", regCalls)
	}
}

func TestObfuscatedUDPBindRoundTripAndWireGuardNetstackLifecycle(t *testing.T) {
	obf := AmneziaObfuscationConfig{
		Enabled: true,
		Jc:      2,
		Jmin:    32,
		Jmax:    48,
		S1:      8,
		H1:      0x11223344,
	}
	b := NewObfuscatedUDPBind(nil, [3]byte{1, 2, 3}, obf)

	// Verify encode -> decode round-trip for a 148-byte WireGuard Type-1 Initiation packet.
	orig := make([]byte, 148)
	orig[0] = wgTypeHandshakeInit
	for i := 4; i < len(orig); i++ {
		orig[i] = byte(i)
	}
	wire := b.encodeOutbound(orig, [3]byte{1, 2, 3}, obf)
	if len(wire) != 148+obf.S1 {
		t.Fatalf("expected padded length %d, got %d", 148+obf.S1, len(wire))
	}
	decoded, ok := b.decodeInbound(wire)
	if !ok || len(decoded) != 148 || decoded[0] != wgTypeHandshakeInit {
		t.Fatalf("decodeInbound failed: ok=%v len=%d type=%d", ok, len(decoded), decoded[0])
	}

	// Start real in-process wireguard-go device over netstack.CreateNetTUN and tear it down cleanly.
	priv, peerPub, _ := GenerateX25519Keypair()
	cfg := WireGuardConfig{
		PrivateKey:    priv,
		PeerPublicKey: peerPub,
		Endpoint:      "127.0.0.1:51820",
		MTU:           1280,
	}
	cfg.Addresses = append(cfg.Addresses, netip.MustParsePrefix("172.16.0.2/32"))
	eng := NewEngine(nil, nil)
	info, err := eng.Start(context.Background(), cfg, "127.0.0.1:51820", "127.0.0.1:51821", EndpointMetrics{RTTMs: 12.5}, true, "", nil)
	if err != nil {
		t.Fatalf("Engine.Start failed: %v", err)
	}
	if !eng.IsRunning() || info.Transport != TransportObfuscatedUDP {
		t.Fatalf("unexpected active info: %+v", info)
	}
	if err := eng.FailoverToSecondary(); err != nil {
		t.Fatalf("FailoverToSecondary failed: %v", err)
	}
	if eng.ActiveInfo().Endpoint != "127.0.0.1:51821" {
		t.Fatalf("expected failover endpoint 127.0.0.1:51821, got %s", eng.ActiveInfo().Endpoint)
	}
	eng.Stop()
	if eng.IsRunning() {
		t.Fatal("expected engine stopped after Stop()")
	}
}

func TestConcurrentProberRanksPrimaryAndSecondary(t *testing.T) {
	// Spawn two real loopback UDP echo servers with distinct artificial latency.
	startResponder := func(delay time.Duration) (string, func()) {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("ListenPacket: %v", err)
		}
		go func() {
			buf := make([]byte, 512)
			for {
				n, addr, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				time.Sleep(delay)
				_, _ = pc.WriteTo(buf[:n], addr)
			}
		}()
		return pc.LocalAddr().String(), func() { _ = pc.Close() }
	}

	fastEP, stopFast := startResponder(2 * time.Millisecond)
	defer stopFast()
	slowEP, stopSlow := startResponder(40 * time.Millisecond)
	defer stopSlow()

	prober := NewProber(nil)
	prober.Samples = 3
	prober.PerProbeTTL = 300 * time.Millisecond

	sum := prober.ProbeAll(context.Background(), []string{slowEP, fastEP})
	if !sum.Primary.Reachable || sum.Primary.Endpoint != fastEP {
		t.Fatalf("expected fast endpoint %s as Primary, got %+v", fastEP, sum.Primary)
	}
	if sum.Secondary == nil || sum.Secondary.Endpoint != slowEP {
		t.Fatalf("expected slow endpoint %s as Secondary, got %+v", slowEP, sum.Secondary)
	}
}

func TestProbePathMeasuresTCPAndParsesURLTargets(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	host, port, err := ParseProbeTarget("https://1.1.1.1/dns-query")
	if err != nil || host != "1.1.1.1" || port != 443 {
		t.Fatalf("ParseProbeTarget(DoH) = (%q, %d, %v), want (1.1.1.1, 443, nil)", host, port, err)
	}
	host, port, err = ParseProbeTarget("tls://9.9.9.9:853")
	if err != nil || host != "9.9.9.9" || port != 853 {
		t.Fatalf("ParseProbeTarget(DoT) = (%q, %d, %v), want (9.9.9.9, 853, nil)", host, port, err)
	}
	host, port, err = ParseProbeTarget("162.159.192.1:2408")
	if err != nil || host != "162.159.192.1" || port != 2408 {
		t.Fatalf("ParseProbeTarget(ip:port) = (%q, %d, %v), want (162.159.192.1, 2408, nil)", host, port, err)
	}

	prober := NewProber(nil)
	prober.Samples = 4
	prober.PerProbeTTL = 500 * time.Millisecond
	prober.SampleDelay = 5 * time.Millisecond

	metrics := prober.ProbePath(context.Background(), ln.Addr().String())
	if !metrics.Reachable || metrics.RTTMs <= 0 || metrics.PacketLoss != 0 {
		t.Fatalf("expected reachable TCP path metrics, got %+v", metrics)
	}
	if len(metrics.Samples) != 4 || metrics.Method != ProbeMethodTCP {
		t.Fatalf("expected 4 TCP samples, got len=%d method=%s", len(metrics.Samples), metrics.Method)
	}

	single, usedMethod := prober.ProbeSingle(context.Background(), ln.Addr().String(), ProbeMethodTCP, 500*time.Millisecond)
	if !single.Reachable || single.RTTMs <= 0 || usedMethod != ProbeMethodTCP {
		t.Fatalf("expected reachable single TCP probe, got sample=%+v method=%s", single, usedMethod)
	}
}

func TestSummarizeSamplesComputesExactRTTJitterAndLoss(t *testing.T) {
	ip := netip.MustParseAddr("1.1.1.1")
	m := summarizeProbeSamples("1.1.1.1:443", ip, 443, ProbeMethodICMP, []ProbeSample{
		{RTTMs: 10.0, Reachable: true},
		{RTTMs: 14.0, Reachable: true},
		{RTTMs: 0, Reachable: false},
		{RTTMs: 12.0, Reachable: true},
	})
	if !m.Reachable {
		t.Fatalf("expected reachable=true, got %+v", m)
	}
	if m.RTTMs != 12.0 {
		t.Fatalf("expected avg RTT=12.0, got %v", m.RTTMs)
	}
	// Consecutive diffs among reachable samples [10, 14, 12]: |14-10|=4, |12-14|=2 -> avg=3.0
	if m.JitterMs != 3.0 {
		t.Fatalf("expected jitter=3.0, got %v", m.JitterMs)
	}
	if m.PacketLoss != 25.0 {
		t.Fatalf("expected loss=25.0, got %v", m.PacketLoss)
	}

	allLost := summarizeProbeSamples("1.1.1.1:443", ip, 443, ProbeMethodICMP, []ProbeSample{
		{Reachable: false},
		{Reachable: false},
	})
	if allLost.Reachable || allLost.RTTMs != 0 || allLost.JitterMs != 0 || allLost.PacketLoss != 100.0 {
		t.Fatalf("unexpected all-lost metrics: %+v", allLost)
	}
}

func TestObfuscatedBindBatchSizeAndSubnetDiversity(t *testing.T) {
	b := NewObfuscatedUDPBind(nil, [3]byte{7, 8, 9}, AmneziaObfuscationConfig{})
	if b.BatchSize() < 16 {
		t.Fatalf("expected batched TX BatchSize >= 16, got %d", b.BatchSize())
	}

	// Verify in-place zero-alloc header application for WireGuard transport packets.
	pkt := make([]byte, 64)
	pkt[0] = wgTypeTransportData
	applyOutboundHeader(pkt, wgTypeTransportData, [3]byte{7, 8, 9}, AmneziaObfuscationConfig{})
	if pkt[1] != 7 || pkt[2] != 8 || pkt[3] != 9 {
		t.Fatalf("expected WARP reserved bytes [7 8 9], got %v", pkt[1:4])
	}
	decoded, ok := b.decodeInbound(pkt)
	if !ok || decoded[1] != 0 || decoded[2] != 0 || decoded[3] != 0 {
		t.Fatalf("decodeInbound failed to strip reserved bytes: ok=%v hdr=%v", ok, decoded[:4])
	}

	// Verify Secondary selection enforces subnet & port diversity when multiple candidates exist.
	prober := NewProber(nil)
	sum := prober.probeCandidatesConcurrent(context.Background(), []string{
		"162.159.192.1:2408",
		"162.159.192.1:500",
		"188.114.96.1:1701",
	}, func(ep string) EndpointMetrics {
		ap := netip.MustParseAddrPort(ep)
		score := 15.0
		if ep == "162.159.192.1:2408" {
			score = 10.0
		} else if ep == "162.159.192.1:500" {
			score = 10.5 // Same IP as Primary! Secondary MUST skip it in favor of diverse subnet/port!
		}
		return EndpointMetrics{Endpoint: ep, IP: ap.Addr(), Port: ap.Port(), RTTMs: score, Reachable: true, Score: score}
	})
	if sum.Primary.Endpoint != "162.159.192.1:2408" {
		t.Fatalf("unexpected primary: %+v", sum.Primary)
	}
	if sum.Secondary == nil || sum.Secondary.Endpoint != "188.114.96.1:1701" {
		t.Fatalf("expected subnet-diverse secondary 188.114.96.1:1701, got %+v", sum.Secondary)
	}
}

func TestStealthRelayProbeRejectsNonConnectHTTPSAndAcceptsConnectProxy(t *testing.T) {
	// 1. Simulate https://cloudflare-dns.com: accepts TLS/HTTP2, but rejects CONNECT with HTTP 400!
	nonProxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	nonProxy.EnableHTTP2 = true
	nonProxy.StartTLS()
	defer nonProxy.Close()

	roots1 := x509.NewCertPool()
	roots1.AddCert(nonProxy.Certificate())
	rBad := NewStealthRelay(nonProxy.URL, nil)
	rBad.TLSRootCAs = roots1
	if _, _, err := rBad.ProbeReachability(context.Background()); err == nil {
		t.Fatal("StealthRelay.ProbeReachability falsely succeeded against a non-CONNECT HTTPS server returning HTTP 400")
	}

	// 2. Simulate a real HTTP/1.1 CONNECT relay returning 200 OK.
	okProxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = buf.Flush()
		// Keep open briefly until client closes probe connection.
		tmp := make([]byte, 16)
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, _ = conn.Read(tmp)
	}))
	defer okProxy.Close()

	roots2 := x509.NewCertPool()
	roots2.AddCert(okProxy.Certificate())
	rGood := NewStealthRelay(okProxy.URL, nil)
	rGood.TLSRootCAs = roots2
	if _, proto, err := rGood.ProbeReachability(context.Background()); err != nil || !strings.Contains(proto, "CONNECT") {
		t.Fatalf("expected StealthRelay.ProbeReachability to succeed on working CONNECT proxy, got proto=%q err=%v", proto, err)
	}
}

func TestBuildHandshakeCandidatesAndImmediateSecondaryInitiation(t *testing.T) {
	// 1. Cloudflare Anycast primary/secondary MUST expand to 4 diverse IP:port candidates covering distinct ports.
	cands := buildHandshakeCandidates("162.159.192.1:2408", "162.159.193.1:2408")
	if len(cands) != 4 {
		t.Fatalf("expected 4 handshake candidates for WARP, got %v", cands)
	}
	ports := make(map[uint16]bool)
	for _, ep := range cands {
		ap := netip.MustParseAddrPort(ep)
		ports[ap.Port()] = true
	}
	if len(ports) < 3 {
		t.Fatalf("expected at least 3 distinct WARP UDP ports in fallback candidates, got %v (ports=%v)", cands, ports)
	}

	// 2. Verify startAndVerifyWireGuard IMMEDIATELY sends a WireGuard Type-1 Initiation packet
	//    to the secondary UDP endpoint after primary times out (instead of waiting 5s RekeyTimeout!).
	deadPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket dead: %v", err)
	}
	defer deadPC.Close()

	secPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket sec: %v", err)
	}
	defer secPC.Close()

	secGotInit := make(chan bool, 1)
	go func() {
		buf := make([]byte, 512)
		_ = secPC.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, rErr := secPC.ReadFrom(buf)
		secGotInit <- (rErr == nil && n >= 148 && buf[0] == wgTypeHandshakeInit)
	}()

	priv, _, _ := GenerateX25519Keypair()
	_, peerPub, _ := GenerateX25519Keypair()
	cfg := WireGuardConfig{
		PrivateKey:          priv,
		PeerPublicKey:       peerPub,
		Endpoint:            deadPC.LocalAddr().String(),
		Addresses:           []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		MTU:                 1280,
		PersistentKeepalive: 25,
	}
	eng := NewEngine(nil, nil)
	localAddrs := []netip.Addr{netip.MustParseAddr("172.16.0.2")}
	dnsAddrs := []netip.Addr{netip.MustParseAddr("1.1.1.1")}

	start := time.Now()
	_, _, _, _, _ = eng.startAndVerifyWireGuard(
		context.Background(),
		cfg,
		localAddrs,
		dnsAddrs,
		[]string{deadPC.LocalAddr().String(), secPC.LocalAddr().String()},
		AmneziaObfuscationConfig{},
		250*time.Millisecond,
		400*time.Millisecond,
	)
	elapsed := time.Since(start)

	select {
	case ok := <-secGotInit:
		if !ok {
			t.Fatal("secondary UDP endpoint did not receive a valid WireGuard Type-1 Handshake Initiation")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for immediate WireGuard Handshake Initiation on secondary endpoint")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("fallback took too long (%v); expected fast handover without 5s RekeyTimeout", elapsed)
	}
}

func TestTunedWireGuardNetstackLoopbackThroughput(t *testing.T) {
	b64ToHex := func(s string) string {
		raw, _ := base64.StdEncoding.DecodeString(s)
		return hex.EncodeToString(raw)
	}

	privA, pubA, _ := GenerateX25519Keypair()
	privB, pubB, _ := GenerateX25519Keypair()

	tunA, err := createTunedNetTUN([]netip.Addr{netip.MustParseAddr("172.16.0.2")}, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, 1380)
	if err != nil {
		t.Fatalf("createTunedNetTUN A: %v", err)
	}
	tunB, err := createTunedNetTUN([]netip.Addr{netip.MustParseAddr("172.16.0.1")}, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, 1380)
	if err != nil {
		_ = tunA.Close()
		t.Fatalf("createTunedNetTUN B: %v", err)
	}

	silent := &device.Logger{Verbosef: func(string, ...any) {}, Errorf: func(string, ...any) {}}
	devA := device.NewDevice(tunA, NewObfuscatedUDPBind(nil, [3]byte{}, AmneziaObfuscationConfig{}), silent)
	defer devA.Close()
	devB := device.NewDevice(tunB, conn.NewDefaultBind(), silent)
	defer devB.Close()

	if err := devB.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=172.16.0.2/32\n", b64ToHex(privB), b64ToHex(pubA))); err != nil {
		t.Fatalf("devB IpcSet: %v", err)
	}
	if err := devB.Up(); err != nil {
		t.Fatalf("devB Up: %v", err)
	}
	ipcB, _ := devB.IpcGet()
	var portB int
	for _, line := range strings.Split(ipcB, "\n") {
		_, _ = fmt.Sscanf(line, "listen_port=%d", &portB)
	}
	if portB == 0 {
		t.Fatalf("failed to read devB listen_port from:\n%s", ipcB)
	}

	if err := devA.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=0.0.0.0/0\n", b64ToHex(privA), b64ToHex(pubB), portB)); err != nil {
		t.Fatalf("devA IpcSet: %v", err)
	}
	if err := devA.Up(); err != nil {
		t.Fatalf("devA Up: %v", err)
	}

	ln, err := tunB.ListenTCP(&net.TCPAddr{IP: net.ParseIP("172.16.0.1"), Port: 8443})
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer ln.Close()

	const totalBytes = 16 * 1024 * 1024
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 64*1024)
		for rem := totalBytes; rem > 0; {
			w := len(buf)
			if w > rem {
				w = rem
			}
			n, wErr := c.Write(buf[:w])
			if wErr != nil {
				return
			}
			rem -= n
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := tunA.DialContext(ctx, "tcp", "172.16.0.1:8443")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer c.Close()

	start := time.Now()
	n, err := io.Copy(io.Discard, c)
	elapsed := time.Since(start)
	if err != nil || n != totalBytes {
		t.Fatalf("WireGuard bulk transfer failed: got %d/%d bytes err=%v", n, totalBytes, err)
	}
	mbps := (float64(n) * 8.0 / 1e6) / elapsed.Seconds()
	retrans := tunB.stack.Stats().TCP.Retransmits.Value()
	t.Logf("Tuned WireGuard netstack: %.2f MiB in %.3fs = %.1f Mbps (retransmits=%d)",
		float64(n)/(1024*1024), elapsed.Seconds(), mbps, retrans)
	if retrans > 50 {
		t.Fatalf("excessive WireGuard TCP retransmits on lossless loopback: %d", retrans)
	}
}

func TestParseWireGuardConfFileRejectsUnsafeAndOversized(t *testing.T) {
	if _, err := ParseWireGuardConfFile(`\\attacker\share\wg0.conf`); err == nil {
		t.Fatal("expected ParseWireGuardConfFile to reject UNC path")
	}
	dir := t.TempDir()
	txtPath := filepath.Join(dir, "wg0.txt")
	_ = os.WriteFile(txtPath, []byte("[Interface]\n"), 0o600)
	if _, err := ParseWireGuardConfFile(txtPath); err == nil {
		t.Fatal("expected ParseWireGuardConfFile to reject non-.conf file")
	}
	bigPath := filepath.Join(dir, "huge.conf")
	_ = os.WriteFile(bigPath, make([]byte, maxWireGuardConfBytes+1), 0o600)
	if _, err := ParseWireGuardConfFile(bigPath); err == nil {
		t.Fatal("expected ParseWireGuardConfFile to reject oversized .conf file")
	}
}



