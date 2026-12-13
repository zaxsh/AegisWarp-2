//go:build windows

package tun

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

func TestDiscoverActivePhysicalNIC(t *testing.T) {
	nic, err := DiscoverActivePhysicalNIC()
	if err != nil {
		t.Skipf("no active physical NIC in test environment: %v", err)
	}
	if nic.InterfaceIndex == 0 || nic.InterfaceLUID == 0 || !nic.LocalIPv4.IsValid() {
		t.Fatalf("incomplete NIC info: %+v", nic)
	}
	t.Logf("Active physical NIC: %q idx=%d luid=0x%x ip=%s gw=%s dns=%v",
		nic.FriendlyName, nic.InterfaceIndex, nic.InterfaceLUID, nic.LocalIPv4, nic.GatewayIPv4, nic.DNSServers)
}

func TestProcessResolverAttributesCurrentProcessSocket(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	pr := NewProcessResolver()
	pid, path := pr.LookupTCP(netip.MustParseAddr("127.0.0.1"), uint16(tcpAddr.Port))
	if int(pid) != os.Getpid() {
		t.Fatalf("expected PID %d, got %d", os.Getpid(), pid)
	}
	if !strings.HasSuffix(strings.ToLower(path), ".exe") {
		t.Fatalf("expected .exe process path, got %q", path)
	}
	if !MatchAppRule(path, []string{path[strings.LastIndexByte(path, '\\')+1:]}) {
		t.Fatalf("MatchAppRule failed for basename of %q", path)
	}
}

type stubFlowHandler struct {
	dnsReply []byte
}

func (s *stubFlowHandler) HandleDNSUDP(ctx context.Context, query []byte) ([]byte, error) {
	req := new(mdns.Msg)
	if err := req.Unpack(query); err != nil {
		return nil, err
	}
	resp := new(mdns.Msg)
	resp.SetReply(req)
	resp.Answer = append(resp.Answer, &mdns.A{
		Hdr: mdns.RR_Header{Name: req.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
		A:   net.ParseIP("1.2.3.4"),
	})
	return resp.Pack()
}
func (s *stubFlowHandler) HandleDNSTCP(ctx context.Context, conn net.Conn)         { _ = conn.Close() }
func (s *stubFlowHandler) HandleTCP(ctx context.Context, conn net.Conn, m FlowMeta) { _ = conn.Close() }
func (s *stubFlowHandler) HandleUDP(ctx context.Context, conn net.Conn, m FlowMeta) { _ = conn.Close() }

// buildRawIPv4UDPPacket crafts a valid IPv4+UDP packet with checksums to exercise the real gVisor netstack.
func buildRawIPv4UDPPacket(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)

	// IPv4 header
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64 // TTL
	pkt[9] = 17 // UDP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	ipSum := ^checksum.Checksum(pkt[:20], 0)
	binary.BigEndian.PutUint16(pkt[10:12], ipSum)

	// UDP header
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	copy(pkt[28:], payload)

	// UDP pseudo-header checksum
	var pseudo [12]byte
	copy(pseudo[0:4], srcIP[:])
	copy(pseudo[4:8], dstIP[:])
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(udpLen))
	c := checksum.Checksum(pseudo[:], 0)
	c = checksum.Checksum(pkt[20:], c)
	udpSum := ^c
	if udpSum == 0 {
		udpSum = 0xFFFF
	}
	binary.BigEndian.PutUint16(pkt[26:28], udpSum)
	return pkt
}

func TestGVisorNetstackVirtualPort53DNSInterception(t *testing.T) {
	ns, err := NewNetstack(1280, &stubFlowHandler{}, nil)
	if err != nil {
		t.Fatalf("NewNetstack: %v", err)
	}
	defer ns.Close()

	q := new(mdns.Msg)
	q.SetQuestion("test.aegiswarp.local.", mdns.TypeA)
	qWire, _ := q.Pack()

	rawReq := buildRawIPv4UDPPacket([4]byte{10, 64, 0, 1}, [4]byte{10, 64, 0, 2}, 54321, 53, qWire)
	ns.InjectRawIPPacket(rawReq)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	rawResp := ns.ReadOutboundIPPacket(ctx)
	if len(rawResp) < 28 {
		t.Fatalf("expected DNS response IP packet from gVisor netstack, got %d bytes", len(rawResp))
	}
	// Strip 20-byte IPv4 header + 8-byte UDP header and unpack DNS response.
	ihl := int(rawResp[0]&0x0F) * 4
	dnsResp := new(mdns.Msg)
	if err := dnsResp.Unpack(rawResp[ihl+8:]); err != nil {
		t.Fatalf("unpack DNS response from TUN packet: %v", err)
	}
	if len(dnsResp.Answer) != 1 || dnsResp.Answer[0].(*mdns.A).A.String() != "1.2.3.4" {
		t.Fatalf("unexpected DNS answer via virtual 10.64.0.2:53: %+v", dnsResp.Answer)
	}

	// Global port-53 capture check: DNS query addressed to an external resolver (208.67.220.123:53)
	// MUST ALSO be transparently intercepted by Engine A (preventing Windows SMHNR leaks!).
	qExt := new(mdns.Msg)
	qExt.SetQuestion("doubleclick.net.", mdns.TypeA)
	qExtWire, _ := qExt.Pack()
	rawExt := buildRawIPv4UDPPacket([4]byte{10, 64, 0, 1}, [4]byte{208, 67, 220, 123}, 54322, 53, qExtWire)
	ns.InjectRawIPPacket(rawExt)

	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	rawExtResp := ns.ReadOutboundIPPacket(ctx2)
	if len(rawExtResp) < 28 {
		t.Fatalf("expected intercepted DNS response for external 208.67.220.123:53, got %d bytes", len(rawExtResp))
	}
	// Verify spoofed source IP matches original destination (208.67.220.123) so OS accepts the reply.
	if rawExtResp[12] != 208 || rawExtResp[13] != 67 || rawExtResp[14] != 220 || rawExtResp[15] != 123 {
		t.Fatalf("unexpected spoofed source IP in external DNS reply: %d.%d.%d.%d", rawExtResp[12], rawExtResp[13], rawExtResp[14], rawExtResp[15])
	}
	ihl2 := int(rawExtResp[0]&0x0F) * 4
	dnsExtResp := new(mdns.Msg)
	if err := dnsExtResp.Unpack(rawExtResp[ihl2+8:]); err != nil {
		t.Fatalf("unpack external intercepted DNS response: %v", err)
	}
	if len(dnsExtResp.Answer) != 1 || dnsExtResp.Answer[0].(*mdns.A).A.String() != "1.2.3.4" {
		t.Fatalf("unexpected external intercepted DNS answer: %+v", dnsExtResp.Answer)
	}
}

func TestBindRawSocketToInterfacesRejectsIPv6WhenPhysicalNICLacksIPv6(t *testing.T) {
	// Reproduce the exact Windows WSAEINVAL bug: physical Wi-Fi has ifIndex4=3 and ifIndex6=0
	// (IPv6 disabled). Binding a tcp6 socket MUST fail cleanly with WSAEAFNOSUPPORT instead of
	// falling back to IPV6_UNICAST_IF=ifIndex4 (which fails with WSAEINVAL or misbinds).
	var gotErr error
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			gotErr = BindRawSocketToInterfaces("tcp6", c, 3, 0)
			return gotErr
		},
	}
	ln, err := lc.Listen(context.Background(), "tcp6", "[::1]:0")
	if ln != nil {
		_ = ln.Close()
	}
	if err == nil {
		t.Fatal("expected IPv6 socket bind with ifIndex6=0 to fail, but it succeeded")
	}
	if !errors.Is(gotErr, windows.WSAEAFNOSUPPORT) {
		t.Fatalf("expected WSAEAFNOSUPPORT when physical NIC lacks IPv6 (ifIndex6=0), got: %v", gotErr)
	}
}

type bulkDownloadHandler struct {
	stubFlowHandler
	totalBytes int
}

func (h *bulkDownloadHandler) HandleTCP(ctx context.Context, conn net.Conn, m FlowMeta) {
	defer conn.Close()
	chunk := make([]byte, 64*1024)
	rem := h.totalBytes
	for rem > 0 {
		w := len(chunk)
		if w > rem {
			w = rem
		}
		n, err := conn.Write(chunk[:w])
		if err != nil {
			return
		}
		rem -= n
	}
}

func TestNetstackSustainedTCPThroughputNoRACKCollapse(t *testing.T) {
	// Regression test for gVisor RACK (rack.go:377 inverted EndSequence comparison on same-tick
	// bursts) + CUBIC (srtt==0 division overflow) collapsing local Wintun TCP downloads to ~0.1 Mbps.
	const mtu = 1500
	const totalBytes = 8 * 1024 * 1024

	ns, err := NewNetstack(mtu, &bulkDownloadHandler{totalBytes: totalBytes}, nil)
	if err != nil {
		t.Fatalf("NewNetstack: %v", err)
	}
	defer ns.Close()
	ns.SetProcessLookupPredicate(func(string, uint16) bool { return false })

	clientStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	defer clientStack.Close()
	noRack := tcpip.TCPRecovery(0)
	_ = clientStack.SetTransportProtocolOption(tcp.ProtocolNumber, &noRack)
	clientEP := channel.New(4096, uint32(mtu), "")
	if tcpErr := clientStack.CreateNIC(1, clientEP); tcpErr != nil {
		t.Fatalf("client CreateNIC: %s", tcpErr)
	}
	_ = clientStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4([4]byte{10, 64, 0, 1}).WithPrefix(),
	}, stack.AddressProperties{})
	clientStack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go func() {
		for {
			pkt := clientEP.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			raw := make([]byte, v.Size())
			_, _ = v.Read(raw)
			v.Release()
			pkt.DecRef()
			ns.InjectRawIPPacket(raw)
		}
	}()
	go func() {
		for {
			raw := ns.ReadOutboundIPPacket(ctx)
			if len(raw) == 0 {
				return
			}
			pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
			clientEP.InjectInbound(ipv4.ProtocolNumber, pb)
			pb.DecRef()
		}
	}()

	c, err := gonet.DialContextTCP(ctx, clientStack, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{1, 1, 1, 1}),
		Port: 443,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialContextTCP: %v", err)
	}
	defer c.Close()

	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	n, readErr := io.Copy(io.Discard, c)
	elapsed := time.Since(start)

	stats := ns.stack.Stats()
	retrans := stats.TCP.Retransmits.Value()
	mbps := (float64(n) * 8.0 / 1e6) / elapsed.Seconds()
	t.Logf("Netstack bulk download: %.2f MiB in %.3fs = %.1f Mbps (retransmits=%d, fastRetrans=%d)",
		float64(n)/(1024*1024), elapsed.Seconds(), mbps, retrans, stats.TCP.FastRetransmit.Value())

	if readErr != nil || n != totalBytes {
		t.Fatalf("bulk download stalled: got %d/%d bytes in %v (err=%v, retransmits=%d)", n, totalBytes, elapsed, readErr, retrans)
	}
	if retrans > 10 {
		t.Fatalf("spurious TCP retransmit storm detected on lossless TUN link: retransmits=%d", retrans)
	}
	minMbps := 100.0
	if os.Getenv("CI") != "" {
		// Shared CI runners under -race add 5-10x instrumentation overhead while running packages in parallel.
		// A real RACK collapse drops below ~5 Mbps alongside a retransmit storm.
		minMbps = 30.0
	}
	if mbps < minMbps {
		t.Fatalf("TUN netstack throughput collapsed: %.1f Mbps (expected >= %.0f Mbps)", mbps, minMbps)
	}
}
