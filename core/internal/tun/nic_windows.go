//go:build windows

package tun

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	// Winsock socket options for outbound interface pinning (anti-routing-loop).
	ipUnicastIf   = 31 // IP_UNICAST_IF (takes interface index in NETWORK byte order!)
	ipv6UnicastIf = 31 // IPV6_UNICAST_IF (takes interface index in HOST byte order!)

	// SIO_UDP_CONNRESET disables Windows ICMP Port Unreachable -> WSAECONNRESET (10054) errors on UDP sockets.
	sioUDPConnReset = 0x9800000C
)

// PhysicalNICInfo describes the active physical default-route Windows network interface.
type PhysicalNICInfo struct {
	InterfaceIndex uint32       `json:"interface_index"`
	IPv6IfIndex    uint32       `json:"ipv6_if_index"`
	InterfaceLUID  uint64       `json:"interface_luid"`
	FriendlyName   string       `json:"friendly_name"`
	Description    string       `json:"description"`
	LocalIPv4      netip.Addr   `json:"local_ipv4"`
	LocalIPv6      netip.Addr   `json:"local_ipv6,omitempty"`
	HasGlobalIPv6  bool         `json:"has_global_ipv6"`
	GatewayIPv4    netip.Addr   `json:"gateway_ipv4"`
	DNSServers     []netip.Addr `json:"dns_servers"`
	Metric         uint32       `json:"metric"`
}

func isVirtualOrAegisAdapter(name, desc string, ifType uint32, allowHyperVExternal bool) bool {
	if ifType == winipcfg.IfTypeSoftwareLoopback || ifType == winipcfg.IfTypeTunnel || ifType == winipcfg.IfTypePropVirtual {
		return true
	}
	low := strings.ToLower(name + " " + desc)
	for _, kw := range []string{"aegiswarp", "wintun", "wireguard", "tailscale", "zerotier", "loopback", "tap-windows", "default switch", "vethernet (wsl"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	if !allowHyperVExternal && strings.Contains(low, "hyper-v virtual ethernet") {
		return true
	}
	return false
}

// DiscoverActivePhysicalNIC finds the best physical default-route network interface
// excluding loopback, Wintun, and AegisWarp virtual adapters.
func DiscoverActivePhysicalNIC() (PhysicalNICInfo, error) {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagIncludePrefix|winipcfg.GAAFlagIncludeGateways)
	if err != nil {
		return PhysicalNICInfo{}, fmt.Errorf("GetAdaptersAddresses: %w", err)
	}

	adapterByLUID := make(map[winipcfg.LUID]*winipcfg.IPAdapterAddresses, len(adapters))
	for _, a := range adapters {
		adapterByLUID[a.LUID] = a
	}

	routes, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return PhysicalNICInfo{}, fmt.Errorf("GetIPForwardTable2: %w", err)
	}

	// Best-effort IPv6 default-route check (::/0) so we only enable dual-stack IPv6 TUN capture
	// when the active physical NIC genuinely has global IPv6 egress (not disabled or link-local-only).
	v6DefaultLUIDs := make(map[winipcfg.LUID]bool)
	if routes6, err6 := winipcfg.GetIPForwardTable2(windows.AF_INET6); err6 == nil {
		for _, r6 := range routes6 {
			if r6.DestinationPrefix.PrefixLength == 0 {
				v6DefaultLUIDs[r6.InterfaceLUID] = true
			}
		}
	}

	type candidate struct {
		info        PhysicalNICInfo
		totalMetric uint64
	}
	collect := func(allowHyperVExternal bool) []candidate {
		var cands []candidate
		for _, r := range routes {
			// Default route 0.0.0.0/0 only.
			if r.DestinationPrefix.PrefixLength != 0 {
				continue
			}
			a, ok := adapterByLUID[r.InterfaceLUID]
			if !ok || a.OperStatus != winipcfg.IfOperStatusUp {
				continue
			}
			name := a.FriendlyName()
			desc := a.Description()
			if isVirtualOrAegisAdapter(name, desc, uint32(a.IfType), allowHyperVExternal) {
				continue
			}

			var localIP, localIPv6 netip.Addr
			for u := a.FirstUnicastAddress; u != nil; u = u.Next {
				if ip, ok := netip.AddrFromSlice(u.Address.IP()); ok {
					ip = ip.Unmap()
					if ip.Is4() && !localIP.IsValid() && !ip.IsLinkLocalUnicast() && !ip.IsLoopback() {
						localIP = ip
					} else if ip.Is6() && !localIPv6.IsValid() && !ip.IsLinkLocalUnicast() && !ip.IsLoopback() && !ip.IsPrivate() {
						localIPv6 = ip
					}
				}
			}
			if !localIP.IsValid() {
				continue
			}

			gwIP := r.NextHop.Addr().Unmap()

			var dnsList []netip.Addr
			for d := a.FirstDNSServerAddress; d != nil; d = d.Next {
				if ip, ok := netip.AddrFromSlice(d.Address.IP()); ok {
					ip = ip.Unmap()
					if !ip.IsLinkLocalUnicast() && ip.String() != "10.64.0.2" && ip.String() != VirtualDNSIPv6 {
						dnsList = append(dnsList, ip)
					}
				}
			}

			totalMetric := uint64(r.Metric) + uint64(a.Ipv4Metric)
			hasGlobalV6 := a.IPv6IfIndex != 0 && localIPv6.IsValid() && v6DefaultLUIDs[a.LUID]
			cands = append(cands, candidate{
				info: PhysicalNICInfo{
					InterfaceIndex: a.IfIndex,
					IPv6IfIndex:    a.IPv6IfIndex,
					InterfaceLUID:  uint64(a.LUID),
					FriendlyName:   name,
					Description:    desc,
					LocalIPv4:      localIP,
					LocalIPv6:      localIPv6,
					HasGlobalIPv6:  hasGlobalV6,
					GatewayIPv4:    gwIP,
					DNSServers:     dnsList,
					Metric:         uint32(totalMetric),
				},
				totalMetric: totalMetric,
			})
		}
		return cands
	}

	cands := collect(false)
	if len(cands) == 0 {
		// Fallback for Hyper-V hosts where physical ethernet is bridged behind an external vSwitch.
		cands = collect(true)
	}
	if len(cands) == 0 {
		return PhysicalNICInfo{}, errors.New("no active physical default-route network interface found")
	}

	sort.Slice(cands, func(i, j int) bool {
		return cands[i].totalMetric < cands[j].totalMetric
	})
	return cands[0].info, nil
}

// DisableUDPConnReset disables Windows SIO_UDP_CONNRESET so ICMP Port Unreachable replies
// from unrelated peers never poison long-lived UDP sockets (WireGuard, QUIC, UDP relay).
func DisableUDPConnReset(rawConn syscall.RawConn) error {
	var ioctlErr error
	err := rawConn.Control(func(fd uintptr) {
		var flag uint32 = 0
		var bytesReturned uint32
		ioctlErr = windows.WSAIoctl(
			windows.Handle(fd),
			sioUDPConnReset,
			(*byte)(unsafe.Pointer(&flag)),
			uint32(unsafe.Sizeof(flag)),
			nil,
			0,
			&bytesReturned,
			nil,
			0,
		)
	})
	if err != nil {
		return err
	}
	return ioctlErr
}

// BindRawSocketToInterface binds an outbound Windows socket directly to physical interface index
// via IP_UNICAST_IF / IPV6_UNICAST_IF so daemon egress NEVER loops back into the Wintun route.
func BindRawSocketToInterface(network string, rawConn syscall.RawConn, ifIndex uint32) error {
	return BindRawSocketToInterfaces(network, rawConn, ifIndex, ifIndex)
}

// BindRawSocketToInterfaces pins IPv4 and/or IPv6 sockets to their respective physical NIC indices
// and disables Windows SIO_UDP_CONNRESET for UDP sockets.
func BindRawSocketToInterfaces(network string, rawConn syscall.RawConn, ifIndex4, ifIndex6 uint32) error {
	isUDP := strings.HasPrefix(network, "udp")
	if isUDP {
		_ = DisableUDPConnReset(rawConn)
	}
	if ifIndex4 == 0 && ifIndex6 == 0 {
		return nil
	}
	var sockErr error
	err := rawConn.Control(func(fd uintptr) {
		handle := windows.Handle(fd)
		if strings.HasSuffix(network, "6") {
			if ifIndex6 == 0 {
				// Physical NIC has no usable IPv6 stack/route: never pass an IPv4-only index to
				// IPV6_UNICAST_IF (which fails with WSAEINVAL) and never leave unbound (routing loop).
				sockErr = windows.WSAEAFNOSUPPORT
				return
			}
			sockErr = windows.SetsockoptInt(handle, windows.IPPROTO_IPV6, ipv6UnicastIf, int(ifIndex6))
			return
		}
		if ifIndex4 != 0 {
			// IP_UNICAST_IF expects the 32-bit interface index in NETWORK byte order (big-endian)!
			var netOrder [4]byte
			binary.BigEndian.PutUint32(netOrder[:], ifIndex4)
			val := *(*int32)(unsafe.Pointer(&netOrder[0]))
			sockErr = windows.SetsockoptInt(handle, windows.IPPROTO_IP, ipUnicastIf, int(val))
		}
		// On dual-stack sockets ("udp"/"tcp" without "4"), also pin IPv6 if available (best-effort).
		if !strings.HasSuffix(network, "4") && ifIndex6 != 0 {
			_ = windows.SetsockoptInt(handle, windows.IPPROTO_IPV6, ipv6UnicastIf, int(ifIndex6))
		}
	})
	if err != nil {
		return err
	}
	return sockErr
}

// SetUDPBufferSizes configures tuned 2 MiB send / 4 MiB recv UDP socket buffers for WireGuard/Anycast.
func SetUDPBufferSizes(rawConn syscall.RawConn, sendBytes, recvBytes int) error {
	var sockErr error
	err := rawConn.Control(func(fd uintptr) {
		handle := windows.Handle(fd)
		if sendBytes > 0 {
			if e := windows.SetsockoptInt(handle, windows.SOL_SOCKET, windows.SO_SNDBUF, sendBytes); e != nil {
				sockErr = e
			}
		}
		if recvBytes > 0 {
			if e := windows.SetsockoptInt(handle, windows.SOL_SOCKET, windows.SO_RCVBUF, recvBytes); e != nil && sockErr == nil {
				sockErr = e
			}
		}
	})
	if err != nil {
		return err
	}
	return sockErr
}

// NewBoundDialer returns a net.Dialer whose sockets always bind to the active physical NIC index
// with aggressive TCP keepalives (detecting dead Wi-Fi/NAT flows in 30s instead of minutes).
func NewBoundDialer(getIfIndex func() uint32, timeout time.Duration) *net.Dialer {
	return NewBoundDialerDualStack(getIfIndex, nil, timeout)
}

// NewBoundDialerDualStack returns a net.Dialer pinned to IPv4 and IPv6 physical interface indices.
func NewBoundDialerDualStack(getIfIdx4, getIfIdx6 func() uint32, timeout time.Duration) *net.Dialer {
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	return &net.Dialer{
		Timeout: timeout,
		KeepAliveConfig: net.KeepAliveConfig{
			Enable:   true,
			Idle:     15 * time.Second,
			Interval: 5 * time.Second,
			Count:    3,
		},
		Control: func(network, address string, c syscall.RawConn) error {
			// Never pin loopback connections to a physical NIC.
			if host, _, err := net.SplitHostPort(address); err == nil {
				if ip, pErr := netip.ParseAddr(host); pErr == nil && ip.IsLoopback() {
					return nil
				}
			}
			var idx4, idx6 uint32
			if getIfIdx4 != nil {
				idx4 = getIfIdx4()
			}
			if getIfIdx6 != nil {
				idx6 = getIfIdx6()
			}
			return BindRawSocketToInterfaces(network, c, idx4, idx6)
		},
	}
}

// NewBoundPacketConn returns a PacketListener factory (matching dns.PacketListenerFunc) whose
// UDP sockets are pinned directly to the active physical NIC via IP_UNICAST_IF / IPV6_UNICAST_IF
// with SIO_UDP_CONNRESET disabled and tuned socket buffers.
func NewBoundPacketConn(getIfIdx4, getIfIdx6 func() uint32) func(ctx context.Context, network string) (net.PacketConn, error) {
	return func(ctx context.Context, network string) (net.PacketConn, error) {
		bindAddr := "0.0.0.0:0"
		if strings.HasSuffix(network, "6") {
			bindAddr = "[::]:0"
		}
		lc := net.ListenConfig{
			Control: func(netw, address string, c syscall.RawConn) error {
				var idx4, idx6 uint32
				if getIfIdx4 != nil {
					idx4 = getIfIdx4()
				}
				if getIfIdx6 != nil {
					idx6 = getIfIdx6()
				}
				if err := BindRawSocketToInterfaces(netw, c, idx4, idx6); err != nil {
					return err
				}
				_ = SetUDPBufferSizes(c, 2*1024*1024, 4*1024*1024)
				return nil
			},
		}
		return lc.ListenPacket(ctx, network, bindAddr)
	}
}
