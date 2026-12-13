//go:build windows

package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
	"github.com/aegiswarp/aegiswarp-2/core/internal/logging"
	mdns "github.com/miekg/dns"
	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	defaultNICID tcpip.NICID = 1
)

// FlowMeta carries transparent Layer-3/Layer-4 metadata and Windows process attribution.
type FlowMeta struct {
	Protocol       string // "tcp" or "udp"
	SrcIP          netip.Addr
	SrcPort        uint16
	DstIP          netip.Addr
	DstPort        uint16
	ProcessPID     uint32
	ProcessPath    string
	ResolveProcess func() (uint32, string)
}

// EnsureProcessPath resolves the owning Windows executable path lazily on demand when
// upfront per-flow process table lookup was skipped on the hot path.
func (m *FlowMeta) EnsureProcessPath() string {
	if m.ProcessPath != "" {
		return m.ProcessPath
	}
	if m.ResolveProcess != nil {
		pid, path := m.ResolveProcess()
		m.ResolveProcess = nil
		m.ProcessPID = pid
		m.ProcessPath = path
	}
	return m.ProcessPath
}

// FlowHandler routes intercepted TUN connections to Engine A (DNS) or Engine C (Smart Router).
type FlowHandler interface {
	HandleDNSUDP(ctx context.Context, query []byte) ([]byte, error)
	HandleDNSTCP(ctx context.Context, conn net.Conn)
	HandleTCP(ctx context.Context, conn net.Conn, meta FlowMeta)
	HandleUDP(ctx context.Context, conn net.Conn, meta FlowMeta)
}

// wintunLinkEndpoint wraps gVisor's channel.Endpoint so that when attached to a live
// WintunDevice, gVisor writes outbound packets straight into the Wintun ring buffer via
// zero-alloc ViewList scatter-copy (eliminating the channel queue, ToView copy, and Pump 2
// goroutine hop). When unattached (unit tests), it falls back cleanly to channel.Endpoint.
type wintunLinkEndpoint struct {
	*channel.Endpoint
	dev atomic.Pointer[WintunDevice]
}

func newWintunLinkEndpoint(mtu uint32) *wintunLinkEndpoint {
	return &wintunLinkEndpoint{
		Endpoint: channel.New(4096, mtu, ""),
	}
}

func (e *wintunLinkEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	dev := e.dev.Load()
	if dev == nil {
		return e.Endpoint.WritePackets(pkts)
	}
	written := 0
	for _, pkt := range pkts.AsSlice() {
		totalLen := pkt.Size()
		if totalLen <= 0 {
			continue
		}
		err := dev.WritePacketFromFunc(totalLen, func(dst []byte) {
			vl, offset := pkt.AsViewList()
			pos := 0
			for v := vl.Front(); v != nil && pos < len(dst); v = v.Next() {
				b := v.AsSlice()
				if offset > 0 {
					if offset >= len(b) {
						offset -= len(b)
						continue
					}
					b = b[offset:]
					offset = 0
				}
				n := copy(dst[pos:], b)
				pos += n
			}
		})
		if err != nil {
			// Drop gracefully on transient ring overflow / close; TCP handles retransmission.
			continue
		}
		written++
	}
	return written, nil
}

// Netstack attaches gVisor's user-space TCP/IP stack to a WintunDevice (or raw packet injector in tests).
type Netstack struct {
	stack        *stack.Stack
	linkEP       *wintunLinkEndpoint
	handler      FlowHandler
	procRes      *ProcessResolver
	logger       *logging.RingLogger
	virtualDNS   netip.Addr
	virtualDNSv6 netip.Addr
	mtu          uint32

	needProcLookup atomic.Pointer[func(proto string, dstPort uint16) bool]

	bytesRx atomic.Uint64
	bytesTx atomic.Uint64

	mu        sync.Mutex
	runCtx    context.Context
	cancel    context.CancelFunc
	stopEvent windows.Handle
	wg        sync.WaitGroup
}

// SetProcessLookupPredicate registers a fast lock-free predicate deciding whether Windows
// socket-to-PID table lookup is required for incoming flows (e.g. when per-app Split Tunneling
// rules are active, or for HTTPS/HTTP flows when Content Shield pin-bypass is enabled).
func (n *Netstack) SetProcessLookupPredicate(fn func(proto string, dstPort uint16) bool) {
	if fn == nil {
		n.needProcLookup.Store(nil)
		return
	}
	n.needProcLookup.Store(&fn)
}

func (n *Netstack) shouldLookupProcess(proto string, dstPort uint16) bool {
	fnPtr := n.needProcLookup.Load()
	if fnPtr == nil || *fnPtr == nil {
		return true
	}
	return (*fnPtr)(proto, dstPort)
}

// NewNetstack initializes gVisor TCP/IP with tuned CUBIC/SACK/RACK/8MiB windows and promiscuous
// + spoofing mode so all captured IPv4/IPv6 flows are terminated cleanly and dispatched to handler.
func NewNetstack(mtu int, handler FlowHandler, logger *logging.RingLogger) (*Netstack, error) {
	if mtu < 1280 {
		mtu = 1280
	} else if mtu > 1500 {
		mtu = 1500
	}
	if handler == nil {
		return nil, errors.New("netstack requires a FlowHandler")
	}

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})

	// High-throughput local TUN TCP stack tuning:
	// - Enable SACK + auto-moderated 1 MiB -> 8 MiB send/receive buffers.
	// - Explicitly disable gVisor RACK (TCPRecovery(0)): gVisor's rack.go:377 has an inverted
	//   EndSequence check on equal monotonic timestamps, which triggers massive spurious
	//   Fast Retransmits on Windows sub-ms Wintun bursts (same clock tick).
	// - Use NewReno on the local in-memory Wintun leg: avoids gVisor CUBIC's srtt==0 divide-by-zero
	//   (int(+Inf) -> MinInt64 cwnd collapse) and HyStart premature exit on local sub-ms links.
	sackOpt := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt)
	ccOpt := tcpip.CongestionControlOption("reno")
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &ccOpt)
	modRecv := tcpip.TCPModerateReceiveBufferOption(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &modRecv)
	rackOpt := tcpip.TCPRecovery(0)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &rackOpt)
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

	linkEP := newWintunLinkEndpoint(uint32(mtu))
	if tcpipErr := s.CreateNIC(defaultNICID, linkEP); tcpipErr != nil {
		s.Close()
		return nil, fmt.Errorf("gVisor CreateNIC: %s", tcpipErr)
	}
	if tcpipErr := s.SetPromiscuousMode(defaultNICID, true); tcpipErr != nil {
		s.Close()
		return nil, fmt.Errorf("gVisor SetPromiscuousMode: %s", tcpipErr)
	}
	if tcpipErr := s.SetSpoofing(defaultNICID, true); tcpipErr != nil {
		s.Close()
		return nil, fmt.Errorf("gVisor SetSpoofing: %s", tcpipErr)
	}

	// Default route inside gVisor back to NIC 1 for both IPv4 & IPv6.
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: defaultNICID},
		{Destination: header.IPv6EmptySubnet, NIC: defaultNICID},
	})

	ns := &Netstack{
		stack:        s,
		linkEP:       linkEP,
		handler:      handler,
		procRes:      NewProcessResolver(),
		logger:       logger,
		virtualDNS:   netip.MustParseAddr(VirtualDNSIP),
		virtualDNSv6: netip.MustParseAddr(VirtualDNSIPv6),
		mtu:          uint32(mtu),
	}

	// TCP Forwarder: 2 MiB initial receive window & 4096 max in-flight handshakes for modern browsers.
	tcpFwd := tcp.NewForwarder(s, 2*1024*1024, 4096, func(r *tcp.ForwarderRequest) {
		ns.onTCPRequest(r)
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// UDP Forwarder: terminates every captured UDP flow cleanly via gonet.NewUDPConn.
	udpFwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) {
		ns.onUDPRequest(r)
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	return ns, nil
}

func tcpipAddrToNetip(a tcpip.Address) netip.Addr {
	b := a.AsSlice()
	if addr, ok := netip.AddrFromSlice(b); ok {
		return addr.Unmap()
	}
	return netip.Addr{}
}

func (n *Netstack) isVirtualDNS(ip netip.Addr) bool {
	return ip == n.virtualDNS || ip == n.virtualDNSv6
}

func (n *Netstack) onTCPRequest(r *tcp.ForwarderRequest) {
	id := r.ID()
	dstIP := tcpipAddrToNetip(id.LocalAddress)
	srcIP := tcpipAddrToNetip(id.RemoteAddress)
	dstPort := id.LocalPort
	srcPort := id.RemotePort

	var wq waiter.Queue
	ep, tcpipErr := r.CreateEndpoint(&wq)
	if tcpipErr != nil {
		r.Complete(true)
		return
	}
	// Disable Nagle on the local Wintun leg and enable keepalive so orphaned sockets reap cleanly.
	ep.SocketOptions().SetDelayOption(false)
	ep.SocketOptions().SetKeepAlive(true)
	kaIdle := tcpip.KeepaliveIdleOption(30 * time.Second)
	kaIntv := tcpip.KeepaliveIntervalOption(10 * time.Second)
	_ = ep.SetSockOpt(&kaIdle)
	_ = ep.SetSockOpt(&kaIntv)
	_ = ep.SetSockOptInt(tcpip.KeepaliveCountOption, 3)

	r.Complete(false)

	conn := gonet.NewTCPConn(&wq, ep)
	ctx := n.currentContext()

	// Global port-53 DNS interception over TCP: capture 10.64.0.2:53, fd64::2:53, and external DNS
	// resolvers (e.g. Windows SMHNR / hardcoded 8.8.8.8:53 / 208.67.220.123:53).
	if dstPort == 53 && (n.isVirtualDNS(dstIP) || !dstIP.IsPrivate()) {
		go n.handler.HandleDNSTCP(ctx, conn)
		return
	}

	counted := &countingConn{Conn: conn, rx: &n.bytesRx, tx: &n.bytesTx}
	// Offload process-table lookup into the per-flow goroutine so the single-threaded Wintun
	// inbound packet pump NEVER stalls on Win32 GetExtendedTcpTable syscalls!
	go func() {
		var pid uint32
		var procPath string
		var resolveFn func() (uint32, string)
		if n.shouldLookupProcess("tcp", dstPort) {
			pid, procPath = n.procRes.LookupTCP(srcIP, srcPort)
		} else {
			resolveFn = func() (uint32, string) {
				return n.procRes.LookupTCP(srcIP, srcPort)
			}
		}
		meta := FlowMeta{
			Protocol:       "tcp",
			SrcIP:          srcIP,
			SrcPort:        srcPort,
			DstIP:          dstIP,
			DstPort:        dstPort,
			ProcessPID:     pid,
			ProcessPath:    procPath,
			ResolveProcess: resolveFn,
		}
		n.handler.HandleTCP(ctx, counted, meta)
	}()
}

func (n *Netstack) onUDPRequest(r *udp.ForwarderRequest) {
	id := r.ID()
	dstIP := tcpipAddrToNetip(id.LocalAddress)
	srcIP := tcpipAddrToNetip(id.RemoteAddress)
	dstPort := id.LocalPort
	srcPort := id.RemotePort

	var wq waiter.Queue
	ep, tcpipErr := r.CreateEndpoint(&wq)
	if tcpipErr != nil {
		return
	}
	conn := gonet.NewUDPConn(&wq, ep)
	ctx := n.currentContext()

	// Global port-53 DNS interception over UDP:
	// - Always intercept 10.64.0.2:53, fd64::2:53, and ALL public DNS IPs.
	// - For private LAN DNS IPs (e.g. 192.168.1.1:53 queried by Windows SMHNR), intercept public
	//   domain queries via Engine A while still forwarding genuinely local LAN queries (.local/.lan/etc.).
	if dstPort == 53 {
		go func() {
			_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
			buf := make([]byte, 4096)
			nr, err := conn.Read(buf)
			if err != nil || nr == 0 {
				_ = conn.Close()
				return
			}
			_ = conn.SetReadDeadline(time.Time{})
			pkt := buf[:nr]

			if !n.isVirtualDNS(dstIP) && dstIP.IsPrivate() && isLocalDNSQuery(pkt) {
				var pid uint32
				var procPath string
				if n.shouldLookupProcess("udp", dstPort) {
					pid, procPath = n.procRes.LookupUDP(srcIP, srcPort)
				}
				meta := FlowMeta{
					Protocol:    "udp",
					SrcIP:       srcIP,
					SrcPort:     srcPort,
					DstIP:       dstIP,
					DstPort:     dstPort,
					ProcessPID:  pid,
					ProcessPath: procPath,
				}
				counted := &countingConn{Conn: &prependUDPConn{Conn: conn, first: pkt}, rx: &n.bytesRx, tx: &n.bytesTx}
				n.handler.HandleUDP(ctx, counted, meta)
				return
			}

			defer conn.Close()
			resp, err := n.handler.HandleDNSUDP(ctx, pkt)
			if err == nil && len(resp) > 0 {
				_, _ = conn.Write(resp)
			}
		}()
		return
	}

	counted := &countingConn{Conn: conn, rx: &n.bytesRx, tx: &n.bytesTx}
	go func() {
		var pid uint32
		var procPath string
		var resolveFn func() (uint32, string)
		if n.shouldLookupProcess("udp", dstPort) {
			pid, procPath = n.procRes.LookupUDP(srcIP, srcPort)
		} else {
			resolveFn = func() (uint32, string) {
				return n.procRes.LookupUDP(srcIP, srcPort)
			}
		}
		meta := FlowMeta{
			Protocol:       "udp",
			SrcIP:          srcIP,
			SrcPort:        srcPort,
			DstIP:          dstIP,
			DstPort:        dstPort,
			ProcessPID:     pid,
			ProcessPath:    procPath,
			ResolveProcess: resolveFn,
		}
		n.handler.HandleUDP(ctx, counted, meta)
	}()
}

func (n *Netstack) currentContext() context.Context {
	n.mu.Lock()
	ctx := n.runCtx
	n.mu.Unlock()
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

// InjectRawIPPacket feeds a raw IPv4/IPv6 packet into gVisor (used by Wintun pump and tests).
func (n *Netstack) InjectRawIPPacket(raw []byte) {
	if len(raw) < 20 {
		return
	}
	var proto tcpip.NetworkProtocolNumber
	switch raw[0] >> 4 {
	case 4:
		proto = ipv4.ProtocolNumber
	case 6:
		proto = ipv6.ProtocolNumber
	default:
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(raw),
	})
	n.linkEP.InjectInbound(proto, pkt)
	pkt.DecRef()
}

// ReadOutboundIPPacket blocks until gVisor emits a response IP packet to write back to Wintun.
func (n *Netstack) ReadOutboundIPPacket(ctx context.Context) []byte {
	pkt := n.linkEP.ReadContext(ctx)
	if pkt == nil {
		return nil
	}
	view := pkt.ToView()
	out := make([]byte, view.Size())
	_, _ = view.Read(out)
	view.Release()
	pkt.DecRef()
	return out
}

// AttachDevice connects WintunDevice directly to gVisor:
// - Outbound (gVisor -> Wintun) writes directly inside WritePackets with zero intermediate channel/copy!
// - Inbound (Wintun -> gVisor) uses ReceivePacketZeroCopy + WaitForMultipleObjects for instant wake & shutdown.
func (n *Netstack) AttachDevice(ctx context.Context, dev *WintunDevice) {
	runCtx, cancel := context.WithCancel(ctx)
	stopEv, _ := windows.CreateEvent(nil, 1, 0, nil) // manual-reset shutdown signal

	n.mu.Lock()
	n.runCtx = runCtx
	n.cancel = cancel
	n.stopEvent = stopEv
	n.mu.Unlock()

	// Enable direct zero-hop outbound writes from gVisor straight into the Wintun ring.
	n.linkEP.dev.Store(dev)

	// Signal stopEv immediately if parent ctx cancels.
	if stopEv != 0 {
		go func() {
			<-runCtx.Done()
			_ = windows.SetEvent(stopEv)
		}()
	}

	// Inbound Pump: Wintun -> gVisor (outbound OS traffic entering TUN).
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		waitEvent := dev.ReadWaitEvent()
		var waitHandles []windows.Handle
		if stopEv != 0 {
			waitHandles = []windows.Handle{waitEvent, stopEv}
		}
		for {
			select {
			case <-runCtx.Done():
				return
			default:
			}
			raw, err := dev.ReceivePacketZeroCopy()
			if err != nil {
				if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
					if len(waitHandles) == 2 {
						_, _ = windows.WaitForMultipleObjects(waitHandles, false, windows.INFINITE)
					} else {
						_, _ = windows.WaitForSingleObject(waitEvent, 100)
					}
					continue
				}
				return
			}
			// InjectRawIPPacket copies raw directly into gVisor's buffer.MakeWithData(raw)
			// in one step, eliminating the extra make([]byte)+copy previously done in ReadPacket().
			n.InjectRawIPPacket(raw)
			dev.ReleaseReceivePacket(raw)
		}
	}()
}

// TrafficCounters returns monotonic (bytesRx, bytesTx).
func (n *Netstack) TrafficCounters() (uint64, uint64) {
	return n.bytesRx.Load(), n.bytesTx.Load()
}

func (n *Netstack) Close() {
	n.linkEP.dev.Store(nil)
	n.mu.Lock()
	cancel := n.cancel
	stopEv := n.stopEvent
	n.cancel = nil
	n.stopEvent = 0
	n.runCtx = nil
	n.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if stopEv != 0 {
		_ = windows.SetEvent(stopEv)
	}
	n.linkEP.Close()
	n.stack.Close()
	n.wg.Wait()
	if stopEv != 0 {
		_ = windows.CloseHandle(stopEv)
	}
}

type countingConn struct {
	net.Conn
	rx *atomic.Uint64
	tx *atomic.Uint64
}

// Read on the TUN-side conn reads bytes sent BY the local application (outbound = Tx).
func (c *countingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.tx.Add(uint64(n))
	}
	return n, err
}

// Write on the TUN-side conn writes bytes received FROM the remote server back to the app (inbound = Rx).
func (c *countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.rx.Add(uint64(n))
	}
	return n, err
}

func (c *countingConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

var _ io.ReadWriteCloser = (*countingConn)(nil)

func isLocalDNSQuery(raw []byte) bool {
	msg := new(mdns.Msg)
	if err := msg.Unpack(raw); err != nil || len(msg.Question) == 0 {
		return false
	}
	return dns.IsLocalDomain(msg.Question[0].Name)
}

type prependUDPConn struct {
	net.Conn
	first []byte
}

func (p *prependUDPConn) Read(b []byte) (int, error) {
	if len(p.first) > 0 {
		n := copy(b, p.first)
		p.first = nil
		return n, nil
	}
	return p.Conn.Read(b)
}
