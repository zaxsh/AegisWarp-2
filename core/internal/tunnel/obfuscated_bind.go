//go:build windows

package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/aegiswarp/aegiswarp-2/core/internal/tun"
	"golang.zx2c4.com/wireguard/conn"
)

const (
	wgSendBufBytes = 2 * 1024 * 1024 // 2 MiB tuned send buffer
	wgRecvBufBytes = 4 * 1024 * 1024 // 4 MiB tuned recv buffer
	wgBatchSize    = 32

	wgTypeHandshakeInit     = 1
	wgTypeHandshakeResponse = 2
	wgTypeCookieReply       = 3
	wgTypeTransportData     = 4
)

// Pooled scratch buffers for padded obfuscated outbound handshakes (zero steady-state allocs).
var wgEncodeScratchPool = sync.Pool{
	New: func() any {
		b := make([]byte, 2048)
		return &b
	},
}

func isTransientWGUdpErr(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case syscall.Errno(10054), // WSAECONNRESET (ICMP Port Unreachable)
			syscall.Errno(10051), // WSAENETUNREACH
			syscall.Errno(10065): // WSAEHOSTUNREACH
			return true
		}
	}
	return false
}

type udpEndpoint struct {
	addrPort netip.AddrPort
}

func (e *udpEndpoint) ClearSrc()                 {}
func (e *udpEndpoint) SrcToString() string       { return "" }
func (e *udpEndpoint) DstToString() string       { return e.addrPort.String() }
func (e *udpEndpoint) DstToBytes() []byte        { b, _ := e.addrPort.MarshalBinary(); return b }
func (e *udpEndpoint) DstIP() netip.Addr         { return e.addrPort.Addr() }
func (e *udpEndpoint) SrcIP() netip.Addr         { return netip.Addr{} }

// ObfuscatedUDPBind implements wireguard-go's conn.Bind with:
//   - Physical NIC pinning (IP_UNICAST_IF) to prevent routing loops
//   - Tuned 2 MiB send / 4 MiB recv UDP buffers
//   - Cloudflare WARP 3-byte reserved client_id header injection
//   - Optional AmneziaWG-compatible junk packet burst & magic/padding obfuscation
type ObfuscatedUDPBind struct {
	mu         sync.Mutex
	getIfIndex func() uint32
	reserved   [3]byte
	obf        AmneziaObfuscationConfig
	conn4      atomic.Pointer[net.UDPConn]
	conn6      atomic.Pointer[net.UDPConn]
	closed     atomic.Bool
}

func NewObfuscatedUDPBind(getIfIndex func() uint32, reserved [3]byte, obf AmneziaObfuscationConfig) *ObfuscatedUDPBind {
	return &ObfuscatedUDPBind{
		getIfIndex: getIfIndex,
		reserved:   reserved,
		obf:        obf,
	}
}

func (b *ObfuscatedUDPBind) Open(uport uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn4.Load() != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}

	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			_ = tun.DisableUDPConnReset(c)
			_ = tun.SetUDPBufferSizes(c, wgSendBufBytes, wgRecvBufBytes)
			if b.getIfIndex != nil {
				if idx := b.getIfIndex(); idx != 0 {
					_ = tun.BindRawSocketToInterface(network, c, idx)
				}
			}
			return nil
		},
	}

	pc, err := lc.ListenPacket(context.Background(), "udp4", net.JoinHostPort("0.0.0.0", portToString(uport)))
	if err != nil {
		return nil, 0, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, 0, errors.New("expected *net.UDPConn")
	}
	b.conn4.Store(uc)
	b.closed.Store(false)

	actualPort := uint16(uc.LocalAddr().(*net.UDPAddr).Port)
	makeRx := func(sock *net.UDPConn) conn.ReceiveFunc {
		// Cache the active peer endpoint object (immutable addrPort) to eliminate per-packet heap allocations.
		var cachedAddr netip.AddrPort
		var cachedEP *udpEndpoint
		return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			if len(packets) == 0 {
				return 0, nil
			}
			for {
				n, addrPort, rErr := sock.ReadFromUDPAddrPort(packets[0])
				if rErr != nil {
					if !b.closed.Load() && isTransientWGUdpErr(rErr) {
						// Ignore transient ICMP unreachable errors instead of tearing down WG rx loop!
						continue
					}
					return 0, rErr
				}
				// De-obfuscate inbound WireGuard packet if AmneziaWG headers/padding were active.
				decoded, ok := b.decodeInbound(packets[0][:n])
				if !ok {
					// Ignore junk packets cleanly.
					continue
				}
				if len(decoded) != n {
					copy(packets[0], decoded)
				}
				sizes[0] = len(decoded)
				if cachedEP == nil || cachedAddr != addrPort {
					cachedAddr = addrPort
					cachedEP = &udpEndpoint{addrPort: addrPort}
				}
				eps[0] = cachedEP
				return 1, nil
			}
		}
	}

	fns := []conn.ReceiveFunc{makeRx(uc)}

	// Best-effort IPv6 UDP bind for BYO WireGuard IPv6 endpoints.
	if pc6, err6 := lc.ListenPacket(context.Background(), "udp6", net.JoinHostPort("::", portToString(actualPort))); err6 == nil {
		if uc6, ok6 := pc6.(*net.UDPConn); ok6 {
			b.conn6.Store(uc6)
			fns = append(fns, makeRx(uc6))
		} else {
			_ = pc6.Close()
		}
	}

	return fns, actualPort, nil
}

func (b *ObfuscatedUDPBind) Close() error {
	b.mu.Lock()
	b.closed.Store(true)
	uc4 := b.conn4.Swap(nil)
	uc6 := b.conn6.Swap(nil)
	b.mu.Unlock()
	var err error
	if uc4 != nil {
		err = uc4.Close()
	}
	if uc6 != nil {
		if e6 := uc6.Close(); e6 != nil && err == nil {
			err = e6
		}
	}
	return err
}

func (b *ObfuscatedUDPBind) SetMark(mark uint32) error { return nil }
func (b *ObfuscatedUDPBind) BatchSize() int            { return wgBatchSize }

func (b *ObfuscatedUDPBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		udpAddr, rErr := net.ResolveUDPAddr("udp", s)
		if rErr != nil {
			return nil, err
		}
		addr, ok := netip.AddrFromSlice(udpAddr.IP)
		if !ok {
			return nil, err
		}
		ap = netip.AddrPortFrom(addr.Unmap(), uint16(udpAddr.Port))
	}
	return &udpEndpoint{addrPort: ap}, nil
}

func (b *ObfuscatedUDPBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	uep, ok := ep.(*udpEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}

	var uc *net.UDPConn
	if uep.addrPort.Addr().Is6() {
		uc = b.conn6.Load()
	} else {
		uc = b.conn4.Load()
	}
	if uc == nil {
		return net.ErrClosed
	}

	obf := b.obf
	reserved := b.reserved

	var scratchPtr *[]byte
	for _, pkt := range bufs {
		if len(pkt) < 4 {
			continue
		}
		msgType := pkt[0]

		// Inject AmneziaWG junk packet burst before handshake initiation to defeat DPI signatures.
		if obf.Enabled && msgType == wgTypeHandshakeInit && obf.Jc > 0 {
			b.sendJunkBurst(uc, uep.addrPort, obf)
		}

		padPrefix := 0
		if obf.Enabled {
			if msgType == wgTypeHandshakeInit && obf.S1 > 0 {
				padPrefix = obf.S1
			} else if msgType == wgTypeHandshakeResponse && obf.S2 > 0 {
				padPrefix = obf.S2
			}
		}

		var wire []byte
		if padPrefix == 0 {
			// Zero-allocation hot path: patch reserved/magic header bytes in-place!
			applyOutboundHeader(pkt, msgType, reserved, obf)
			wire = pkt
		} else {
			if scratchPtr == nil {
				scratchPtr = wgEncodeScratchPool.Get().(*[]byte)
			}
			need := padPrefix + len(pkt)
			if len(*scratchPtr) < need {
				*scratchPtr = make([]byte, need)
			}
			out := (*scratchPtr)[:need]
			_, _ = rand.Read(out[:padPrefix])
			body := out[padPrefix:]
			copy(body, pkt)
			applyOutboundHeader(body, msgType, reserved, obf)
			wire = out
		}

		if _, err := uc.WriteToUDPAddrPort(wire, uep.addrPort); err != nil {
			if scratchPtr != nil {
				wgEncodeScratchPool.Put(scratchPtr)
			}
			if isTransientWGUdpErr(err) {
				continue
			}
			return err
		}
	}
	if scratchPtr != nil {
		wgEncodeScratchPool.Put(scratchPtr)
	}
	return nil
}

func applyOutboundHeader(body []byte, msgType byte, reserved [3]byte, obf AmneziaObfuscationConfig) {
	// Apply Cloudflare WARP 3-byte client_id in WireGuard reserved bytes [1..3].
	if reserved != ([3]byte{}) && (msgType == wgTypeHandshakeInit || msgType == wgTypeHandshakeResponse || msgType == wgTypeTransportData) {
		body[1] = reserved[0]
		body[2] = reserved[1]
		body[3] = reserved[2]
	}

	// Optional AmneziaWG custom 4-byte message-type magic substitution.
	if obf.Enabled {
		switch msgType {
		case wgTypeHandshakeInit:
			if obf.H1 != 0 {
				binary.LittleEndian.PutUint32(body[0:4], obf.H1)
			}
		case wgTypeHandshakeResponse:
			if obf.H2 != 0 {
				binary.LittleEndian.PutUint32(body[0:4], obf.H2)
			}
		case wgTypeCookieReply:
			if obf.H3 != 0 {
				binary.LittleEndian.PutUint32(body[0:4], obf.H3)
			}
		case wgTypeTransportData:
			if obf.H4 != 0 {
				binary.LittleEndian.PutUint32(body[0:4], obf.H4)
			}
		}
	}
}

func (b *ObfuscatedUDPBind) sendJunkBurst(uc *net.UDPConn, dst netip.AddrPort, obf AmneziaObfuscationConfig) {
	jmin := obf.Jmin
	jmax := obf.Jmax
	if jmin < 16 {
		jmin = 40
	}
	if jmax < jmin {
		jmax = jmin + 32
	}
	span := jmax - jmin + 1
	for i := 0; i < obf.Jc; i++ {
		nBig, _ := rand.Int(rand.Reader, big.NewInt(int64(span)))
		sz := jmin + int(nBig.Int64())
		junk := make([]byte, sz)
		_, _ = rand.Read(junk)
		// Ensure junk does not look like a standard WG packet header (1..4).
		if junk[0] <= 4 {
			junk[0] = 0x9A
		}
		_, _ = uc.WriteToUDPAddrPort(junk, dst)
	}
}

func (b *ObfuscatedUDPBind) encodeOutbound(pkt []byte, reserved [3]byte, obf AmneziaObfuscationConfig) []byte {
	msgType := pkt[0]
	padPrefix := 0
	if obf.Enabled {
		if msgType == wgTypeHandshakeInit && obf.S1 > 0 {
			padPrefix = obf.S1
		} else if msgType == wgTypeHandshakeResponse && obf.S2 > 0 {
			padPrefix = obf.S2
		}
	}

	out := make([]byte, padPrefix+len(pkt))
	if padPrefix > 0 {
		_, _ = rand.Read(out[:padPrefix])
	}
	body := out[padPrefix:]
	copy(body, pkt)
	applyOutboundHeader(body, msgType, reserved, obf)
	return out
}

func (b *ObfuscatedUDPBind) decodeInbound(raw []byte) ([]byte, bool) {
	if len(raw) < 4 {
		return nil, false
	}
	obf := b.obf
	data := raw

	if obf.Enabled {
		// Strip S1/S2 prefix if custom padding matches expected WG handshake lengths.
		if obf.S1 > 0 && len(raw) == 148+obf.S1 {
			data = raw[obf.S1:]
		} else if obf.S2 > 0 && len(raw) == 92+obf.S2 {
			data = raw[obf.S2:]
		}

		hdr := binary.LittleEndian.Uint32(data[0:4])
		switch {
		case obf.H1 != 0 && hdr == obf.H1:
			binary.LittleEndian.PutUint32(data[0:4], wgTypeHandshakeInit)
		case obf.H2 != 0 && hdr == obf.H2:
			binary.LittleEndian.PutUint32(data[0:4], wgTypeHandshakeResponse)
		case obf.H3 != 0 && hdr == obf.H3:
			binary.LittleEndian.PutUint32(data[0:4], wgTypeCookieReply)
		case obf.H4 != 0 && hdr == obf.H4:
			binary.LittleEndian.PutUint32(data[0:4], wgTypeTransportData)
		}
	}

	// Zero out WARP reserved bytes [1..3] before handing packet to wireguard-go.
	if data[0] >= wgTypeHandshakeInit && data[0] <= wgTypeTransportData {
		data[1] = 0
		data[2] = 0
		data[3] = 0
		return data, true
	}
	return nil, false
}

func portToString(p uint16) string {
	if p == 0 {
		return "0"
	}
	return net.JoinHostPort("", stringFromUint16(p))[1:]
}

func stringFromUint16(v uint16) string {
	var buf [6]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
