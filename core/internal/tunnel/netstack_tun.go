//go:build windows

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	mdns "github.com/miekg/dns"
	wgtun "golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	wgTunNICID     tcpip.NICID = 1
	wgTunBatchSize             = 32
	wgTunQueueCap              = 2048
)

// tunedNetTUN is a high-throughput, batched in-process gVisor TCP/IP stack implementing
// wireguard-go's tun.Device. Unlike stock wireguard/tun/netstack:
//   - Disables gVisor RACK (TCPRecovery(0)) to avoid gVisor's rack.go:377 inverted EndSequence
//     bug that causes spurious fast-retransmit storms on Windows monotonic clock ticks.
//   - Uses SACK + NewReno + auto-moderated 1 MiB -> 8 MiB send/receive buffers (high-BDP WAN
//     headroom with zero CUBIC srtt==0 divide-by-zero collapse hazard).
//   - Batches up to 32 packets per Read() directly from PacketBuffer ViewLists with zero
//     intermediate ToView() heap copies and zero synchronous WriteNotify() blocking.
//   - Properly DecRef()s every inbound PacketBuffer after InjectInbound (zero ref leak).
type tunedNetTUN struct {
	stack      *stack.Stack
	ep         *wgLinkEndpoint
	events     chan wgtun.Event
	mtu        int
	dnsServers []netip.Addr
	hasV4      bool
	hasV6      bool
	closeOnce  sync.Once
}

type wgLinkEndpoint struct {
	mu         sync.RWMutex
	dispatcher stack.NetworkDispatcher
	mtu        uint32
	outbound   chan *stack.PacketBuffer
	closed     atomic.Bool
}

var _ stack.LinkEndpoint = (*wgLinkEndpoint)(nil)

func newWGLinkEndpoint(mtu uint32) *wgLinkEndpoint {
	return &wgLinkEndpoint{
		mtu:      mtu,
		outbound: make(chan *stack.PacketBuffer, wgTunQueueCap),
	}
}

func (e *wgLinkEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	e.mu.Lock()
	e.dispatcher = dispatcher
	e.mu.Unlock()
}

func (e *wgLinkEndpoint) IsAttached() bool {
	e.mu.RLock()
	ok := e.dispatcher != nil
	e.mu.RUnlock()
	return ok
}

func (e *wgLinkEndpoint) MTU() uint32                                { return e.mtu }
func (e *wgLinkEndpoint) SetMTU(mtu uint32)                          { e.mtu = mtu }
func (e *wgLinkEndpoint) Capabilities() stack.LinkEndpointCapabilities { return stack.CapabilityNone }
func (e *wgLinkEndpoint) MaxHeaderLength() uint16                    { return 0 }
func (e *wgLinkEndpoint) LinkAddress() tcpip.LinkAddress             { return "" }
func (e *wgLinkEndpoint) SetLinkAddress(tcpip.LinkAddress)           {}
func (e *wgLinkEndpoint) Wait()                                      {}
func (e *wgLinkEndpoint) ARPHardwareType() header.ARPHardwareType    { return header.ARPHardwareNone }
func (e *wgLinkEndpoint) AddHeader(*stack.PacketBuffer)              {}
func (e *wgLinkEndpoint) ParseHeader(*stack.PacketBuffer) bool       { return true }
func (e *wgLinkEndpoint) SetOnCloseAction(func())                    {}

func (e *wgLinkEndpoint) Close() {
	if e.closed.Swap(true) {
		return
	}
	e.mu.Lock()
	close(e.outbound)
	e.mu.Unlock()
	for pkt := range e.outbound {
		if pkt != nil {
			pkt.DecRef()
		}
	}
}

func (e *wgLinkEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	if e.closed.Load() {
		return 0, &tcpip.ErrClosedForSend{}
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.closed.Load() {
		return 0, &tcpip.ErrClosedForSend{}
	}

	written := 0
	for _, pkt := range pkts.AsSlice() {
		if pkt.Size() <= 0 {
			continue
		}
		cloned := pkt.Clone()
		select {
		case e.outbound <- cloned:
			written++
		default:
			cloned.DecRef()
			if written == 0 {
				return 0, &tcpip.ErrNoBufferSpace{}
			}
			return written, nil
		}
	}
	return written, nil
}

func (e *wgLinkEndpoint) injectInbound(proto tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	e.mu.RLock()
	d := e.dispatcher
	e.mu.RUnlock()
	if d != nil {
		d.DeliverNetworkPacket(proto, pkt)
	}
}

func createTunedNetTUN(localAddresses, dnsServers []netip.Addr, mtu int) (*tunedNetTUN, error) {
	if mtu < 1280 {
		mtu = 1280
	}
	opts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		HandleLocal:        true,
	}
	s := stack.New(opts)

	// High-throughput, RACK-bug-free gVisor TCP tuning for WireGuard WAN links.
	sackOpt := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt)
	ccOpt := tcpip.CongestionControlOption("reno")
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &ccOpt)
	rackOpt := tcpip.TCPRecovery(0)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &rackOpt)
	modRecv := tcpip.TCPModerateReceiveBufferOption(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &modRecv)
	recvRange := tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     4 * 1024,
		Default: 1 * 1024 * 1024,
		Max:     8 * 1024 * 1024,
	}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &recvRange)
	sendRange := tcpip.TCPSendBufferSizeRangeOption{
		Min:     4 * 1024,
		Default: 1 * 1024 * 1024,
		Max:     8 * 1024 * 1024,
	}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sendRange)

	ep := newWGLinkEndpoint(uint32(mtu))
	if tcpipErr := s.CreateNIC(wgTunNICID, ep); tcpipErr != nil {
		ep.Close()
		s.Close()
		return nil, fmt.Errorf("CreateNIC: %v", tcpipErr)
	}

	dev := &tunedNetTUN{
		stack:      s,
		ep:         ep,
		events:     make(chan wgtun.Event, 10),
		mtu:        mtu,
		dnsServers: dnsServers,
	}

	for _, ip := range localAddresses {
		ip = ip.Unmap()
		if !ip.IsValid() {
			continue
		}
		var protoNumber tcpip.NetworkProtocolNumber
		if ip.Is4() {
			protoNumber = ipv4.ProtocolNumber
		} else {
			protoNumber = ipv6.ProtocolNumber
		}
		protoAddr := tcpip.ProtocolAddress{
			Protocol:          protoNumber,
			AddressWithPrefix: tcpip.AddrFromSlice(ip.AsSlice()).WithPrefix(),
		}
		if tcpipErr := s.AddProtocolAddress(wgTunNICID, protoAddr, stack.AddressProperties{}); tcpipErr != nil {
			_ = dev.Close()
			return nil, fmt.Errorf("AddProtocolAddress(%v): %v", ip, tcpipErr)
		}
		if ip.Is4() {
			dev.hasV4 = true
		} else {
			dev.hasV6 = true
		}
	}

	var routes []tcpip.Route
	if dev.hasV4 {
		routes = append(routes, tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: wgTunNICID})
	}
	if dev.hasV6 {
		routes = append(routes, tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: wgTunNICID})
	}
	s.SetRouteTable(routes)

	dev.events <- wgtun.EventUp
	return dev, nil
}

func (t *tunedNetTUN) File() *os.File          { return nil }
func (t *tunedNetTUN) Name() (string, error)   { return "aegis-wg", nil }
func (t *tunedNetTUN) MTU() (int, error)       { return t.mtu, nil }
func (t *tunedNetTUN) Events() <-chan wgtun.Event { return t.events }
func (t *tunedNetTUN) BatchSize() int          { return wgTunBatchSize }

// Read drains up to len(bufs) outbound packets from gVisor directly into wireguard-go's
// pre-allocated packet buffers with zero intermediate View allocation.
func (t *tunedNetTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	first, ok := <-t.ep.outbound
	if !ok {
		return 0, os.ErrClosed
	}

	count := 0
	copyPacket := func(pkt *stack.PacketBuffer) {
		defer pkt.DecRef()
		dst := bufs[count][offset:]
		vl, off := pkt.AsViewList()
		pos := 0
		for v := vl.Front(); v != nil && pos < len(dst); v = v.Next() {
			b := v.AsSlice()
			if off > 0 {
				if off >= len(b) {
					off -= len(b)
					continue
				}
				b = b[off:]
				off = 0
			}
			pos += copy(dst[pos:], b)
		}
		sizes[count] = pos
		count++
	}

	copyPacket(first)
	for count < len(bufs) {
		select {
		case pkt, ok := <-t.ep.outbound:
			if !ok {
				return count, nil
			}
			copyPacket(pkt)
		default:
			return count, nil
		}
	}
	return count, nil
}

// Write injects decrypted WireGuard IP packets into gVisor and immediately releases each
// PacketBuffer reference after DeliverNetworkPacket returns.
func (t *tunedNetTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, buf := range bufs {
		packet := buf[offset:]
		if len(packet) == 0 {
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch packet[0] >> 4 {
		case 4:
			proto = header.IPv4ProtocolNumber
		case 6:
			proto = header.IPv6ProtocolNumber
		default:
			return 0, syscall.EAFNOSUPPORT
		}
		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(packet),
		})
		t.ep.injectInbound(proto, pkb)
		pkb.DecRef()
	}
	return len(bufs), nil
}

func (t *tunedNetTUN) Close() error {
	t.closeOnce.Do(func() {
		_ = t.stack.RemoveNIC(wgTunNICID)
		t.stack.Close()
		t.ep.Close()
		close(t.events)
	})
	return nil
}

func wgFullAddr(ap netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	ip := ap.Addr().Unmap()
	pn := ipv4.ProtocolNumber
	if ip.Is6() {
		pn = ipv6.ProtocolNumber
	}
	return tcpip.FullAddress{
		NIC:  wgTunNICID,
		Addr: tcpip.AddrFromSlice(ip.AsSlice()),
		Port: ap.Port(),
	}, pn
}

func (t *tunedNetTUN) ListenTCP(addr *net.TCPAddr) (*gonet.TCPListener, error) {
	ip, ok := netip.AddrFromSlice(addr.IP)
	if !ok {
		return nil, errors.New("invalid listen IP")
	}
	fa, pn := wgFullAddr(netip.AddrPortFrom(ip.Unmap(), uint16(addr.Port)))
	return gonet.ListenTCP(t.stack, fa, pn)
}

func (t *tunedNetTUN) DialContextTCPAddrPort(ctx context.Context, ap netip.AddrPort) (*gonet.TCPConn, error) {
	fa, pn := wgFullAddr(ap)
	return gonet.DialContextTCP(ctx, t.stack, fa, pn)
}

func (t *tunedNetTUN) DialUDPAddrPort(laddr, raddr netip.AddrPort) (*gonet.UDPConn, error) {
	var lfa, rfa *tcpip.FullAddress
	var pn tcpip.NetworkProtocolNumber
	if laddr.IsValid() || laddr.Port() > 0 {
		fa, p := wgFullAddr(laddr)
		lfa, pn = &fa, p
	}
	if raddr.IsValid() || raddr.Port() > 0 {
		fa, p := wgFullAddr(raddr)
		rfa, pn = &fa, p
	}
	return gonet.DialUDP(t.stack, lfa, rfa, pn)
}

// DialContext opens a TCP or UDP connection directly through the tuned WireGuard gVisor stack.
// IP literals bypass DNS with zero overhead; hostnames resolve over UDP/53 inside the tunnel.
func (t *tunedNetTUN) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var isTCP, isUDP bool
	acceptV4, acceptV6 := true, true
	switch strings.ToLower(network) {
	case "tcp":
		isTCP = true
	case "tcp4":
		isTCP, acceptV6 = true, false
	case "tcp6":
		isTCP, acceptV4 = true, false
	case "udp":
		isUDP = true
	case "udp4":
		isUDP, acceptV6 = true, false
	case "udp6":
		isUDP, acceptV4 = true, false
	default:
		return nil, &net.OpError{Op: "dial", Net: network, Err: net.UnknownNetworkError(network)}
	}

	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, &net.OpError{Op: "dial", Net: network, Err: fmt.Errorf("invalid port %q", portStr)}
	}

	// Fast path: IP literal (99.9% of SmartRouter calls).
	if ip, pErr := netip.ParseAddr(host); pErr == nil {
		ip = ip.Unmap()
		if (ip.Is4() && (!acceptV4 || !t.hasV4)) || (ip.Is6() && (!acceptV6 || !t.hasV6)) {
			return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("address family unavailable in tunnel")}
		}
		ap := netip.AddrPortFrom(ip, uint16(port))
		if isTCP {
			return t.DialContextTCPAddrPort(ctx, ap)
		}
		if isUDP {
			return t.DialUDPAddrPort(netip.AddrPort{}, ap)
		}
	}

	// Hostname path (e.g. NetShield updates in FullAnycastPrivacy): resolve inside tunnel via DNS.
	ips, err := t.lookupHost(ctx, host, acceptV4 && t.hasV4, acceptV6 && t.hasV6)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	var firstErr error
	for _, ip := range ips {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		ap := netip.AddrPortFrom(ip, uint16(port))
		var c net.Conn
		if isTCP {
			c, err = t.DialContextTCPAddrPort(ctx, ap)
		} else {
			c, err = t.DialUDPAddrPort(netip.AddrPort{}, ap)
		}
		if err == nil {
			return c, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = errors.New("no suitable address resolved in tunnel")
	}
	return nil, firstErr
}

func (t *tunedNetTUN) lookupHost(ctx context.Context, host string, wantV4, wantV6 bool) ([]netip.Addr, error) {
	if len(t.dnsServers) == 0 {
		return nil, errors.New("no tunnel DNS servers configured")
	}
	var qtypes []uint16
	if wantV4 {
		qtypes = append(qtypes, mdns.TypeA)
	}
	if wantV6 {
		qtypes = append(qtypes, mdns.TypeAAAA)
	}
	if len(qtypes) == 0 {
		return nil, errors.New("no address family enabled in tunnel")
	}

	var out []netip.Addr
	var lastErr error
	for _, srv := range t.dnsServers {
		srv = srv.Unmap()
		if (srv.Is4() && !t.hasV4) || (srv.Is6() && !t.hasV6) {
			continue
		}
		for _, qt := range qtypes {
			req := new(mdns.Msg)
			req.SetQuestion(mdns.Fqdn(host), qt)
			req.RecursionDesired = true
			wire, mErr := req.Pack()
			if mErr != nil {
				lastErr = mErr
				continue
			}
			conn, dErr := t.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(srv, 53))
			if dErr != nil {
				lastErr = dErr
				continue
			}
			dl := time.Now().Add(3 * time.Second)
			if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
				dl = ctxDL
			}
			_ = conn.SetDeadline(dl)
			if _, wErr := conn.Write(wire); wErr != nil {
				_ = conn.Close()
				lastErr = wErr
				continue
			}
			buf := make([]byte, 4096)
			n, rErr := conn.Read(buf)
			_ = conn.Close()
			if rErr != nil {
				lastErr = rErr
				continue
			}
			resp := new(mdns.Msg)
			if uErr := resp.Unpack(buf[:n]); uErr != nil {
				lastErr = uErr
				continue
			}
			for _, rr := range resp.Answer {
				switch v := rr.(type) {
				case *mdns.A:
					if ip, ok := netip.AddrFromSlice(v.A); ok && wantV4 {
						out = append(out, ip.Unmap())
					}
				case *mdns.AAAA:
					if ip, ok := netip.AddrFromSlice(v.AAAA); ok && wantV6 {
						out = append(out, ip.Unmap())
					}
				}
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("no tunnel DNS records for %s", host)
}
