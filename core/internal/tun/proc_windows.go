//go:build windows

package tun

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	tcpTableOwnerPIDAll = 5
	udpTableOwnerPIDAll = 1
)

var (
	modIphlpapiProc         = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modIphlpapiProc.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = modIphlpapiProc.NewProc("GetExtendedUdpTable")
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeId  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeId uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

type mibUDPRowOwnerPID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPID uint32
}

type mibUDP6RowOwnerPID struct {
	LocalAddr    [16]byte
	LocalScopeId uint32
	LocalPort    uint32
	OwningPID    uint32
}

// Pooled scratch buffers for GetExtendedTcpTable / GetExtendedUdpTable cut Win32 syscalls
// in half (1 call instead of 2) and eliminate steady-state heap allocations per flow.
var socketTableBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

func fetchSocketTable(proc *windows.LazyProc, family, tableClass uint32) (*[]byte, []byte, bool) {
	bufPtr := socketTableBufPool.Get().(*[]byte)
	buf := *bufPtr
	for attempt := 0; attempt < 2; attempt++ {
		size := uint32(len(buf))
		r1, _, _ := proc.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(family),
			uintptr(tableClass),
			0,
		)
		if r1 == 0 {
			return bufPtr, buf[:size], true
		}
		if r1 == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) && size > 0 {
			// Cap growth at 4 MiB to stay bounded under pathological socket tables.
			nextCap := int(size) + 8192
			if nextCap > 4*1024*1024 {
				nextCap = 4 * 1024 * 1024
			}
			buf = make([]byte, nextCap)
			*bufPtr = buf
			continue
		}
		break
	}
	socketTableBufPool.Put(bufPtr)
	return nil, nil, false
}

type pidCacheEntry struct {
	path      string
	expiresAt time.Time
}

// ProcessResolver attributes local TCP/UDP 4-tuples to their owning Windows executable path
// using GetExtendedTcpTable / GetExtendedUdpTable + QueryFullProcessImageNameW with a bounded cache.
type ProcessResolver struct {
	mu       sync.RWMutex
	pidCache map[uint32]pidCacheEntry
	ttl      time.Duration
}

func NewProcessResolver() *ProcessResolver {
	return &ProcessResolver{
		pidCache: make(map[uint32]pidCacheEntry, 256),
		ttl:      15 * time.Second,
	}
}

func ntohsPort(raw uint32) uint16 {
	var b [2]byte
	b[0] = byte(raw & 0xFF)
	b[1] = byte((raw >> 8) & 0xFF)
	return binary.BigEndian.Uint16(b[:])
}

func ipv4FromDWORD(raw uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{
		byte(raw & 0xFF),
		byte((raw >> 8) & 0xFF),
		byte((raw >> 16) & 0xFF),
		byte((raw >> 24) & 0xFF),
	})
}

// LookupTCP returns the PID and full executable path for a local IPv4 or IPv6 TCP socket.
func (p *ProcessResolver) LookupTCP(localIP netip.Addr, localPort uint16) (uint32, string) {
	localIP = localIP.Unmap()
	var pid uint32
	if localIP.Is6() {
		pid = findTCPv6OwnerPID(localIP, localPort)
	} else {
		pid = findTCPv4OwnerPID(localIP, localPort)
	}
	if pid == 0 {
		return 0, ""
	}
	return pid, p.ResolvePIDPath(pid)
}

// LookupUDP returns the PID and full executable path for a local IPv4 or IPv6 UDP socket.
func (p *ProcessResolver) LookupUDP(localIP netip.Addr, localPort uint16) (uint32, string) {
	localIP = localIP.Unmap()
	var pid uint32
	if localIP.Is6() {
		pid = findUDPv6OwnerPID(localIP, localPort)
	} else {
		pid = findUDPv4OwnerPID(localIP, localPort)
	}
	if pid == 0 {
		return 0, ""
	}
	return pid, p.ResolvePIDPath(pid)
}

// ResolvePIDPath returns the full Win32 executable path for pid (cached for 15s).
func (p *ProcessResolver) ResolvePIDPath(pid uint32) string {
	if pid == 0 || pid == 4 {
		return ""
	}
	now := time.Now()
	p.mu.RLock()
	e, ok := p.pidCache[pid]
	p.mu.RUnlock()
	if ok && now.Before(e.expiresAt) {
		return e.path
	}

	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	fullPath := windows.UTF16ToString(buf[:size])

	p.mu.Lock()
	if len(p.pidCache) > 2048 {
		for k, v := range p.pidCache {
			if now.After(v.expiresAt) {
				delete(p.pidCache, k)
			}
		}
	}
	p.pidCache[pid] = pidCacheEntry{
		path:      fullPath,
		expiresAt: now.Add(p.ttl),
	}
	p.mu.Unlock()
	return fullPath
}

func findTCPv4OwnerPID(localIP netip.Addr, localPort uint16) uint32 {
	bufPtr, buf, ok := fetchSocketTable(procGetExtendedTcpTable, windows.AF_INET, tcpTableOwnerPIDAll)
	if !ok {
		return 0
	}
	defer socketTableBufPool.Put(bufPtr)
	if len(buf) < 4 {
		return 0
	}
	numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
	rowSize := unsafe.Sizeof(mibTCPRowOwnerPID{})
	maxRows := (uintptr(len(buf)) - 4) / rowSize
	if uintptr(numEntries) > maxRows {
		numEntries = uint32(maxRows)
	}
	if numEntries == 0 {
		return 0
	}
	rows := unsafe.Slice((*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4])), numEntries)
	localIP = localIP.Unmap()

	var fallbackPID uint32
	for i := range rows {
		row := &rows[i]
		if ntohsPort(row.LocalPort) != localPort {
			continue
		}
		rowIP := ipv4FromDWORD(row.LocalAddr)
		if localIP.IsValid() && rowIP == localIP {
			return row.OwningPID
		}
		if rowIP.IsUnspecified() || fallbackPID == 0 {
			fallbackPID = row.OwningPID
		}
	}
	return fallbackPID
}

func findTCPv6OwnerPID(localIP netip.Addr, localPort uint16) uint32 {
	bufPtr, buf, ok := fetchSocketTable(procGetExtendedTcpTable, windows.AF_INET6, tcpTableOwnerPIDAll)
	if !ok {
		return 0
	}
	defer socketTableBufPool.Put(bufPtr)
	if len(buf) < 4 {
		return 0
	}
	numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
	rowSize := unsafe.Sizeof(mibTCP6RowOwnerPID{})
	maxRows := (uintptr(len(buf)) - 4) / rowSize
	if uintptr(numEntries) > maxRows {
		numEntries = uint32(maxRows)
	}
	if numEntries == 0 {
		return 0
	}
	rows := unsafe.Slice((*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[4])), numEntries)

	var fallbackPID uint32
	for i := range rows {
		row := &rows[i]
		if ntohsPort(row.LocalPort) != localPort {
			continue
		}
		rowIP := netip.AddrFrom16(row.LocalAddr)
		if localIP.IsValid() && rowIP == localIP {
			return row.OwningPID
		}
		if rowIP.IsUnspecified() || fallbackPID == 0 {
			fallbackPID = row.OwningPID
		}
	}
	return fallbackPID
}

func findUDPv4OwnerPID(localIP netip.Addr, localPort uint16) uint32 {
	bufPtr, buf, ok := fetchSocketTable(procGetExtendedUdpTable, windows.AF_INET, udpTableOwnerPIDAll)
	if !ok {
		return 0
	}
	defer socketTableBufPool.Put(bufPtr)
	if len(buf) < 4 {
		return 0
	}
	numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
	rowSize := unsafe.Sizeof(mibUDPRowOwnerPID{})
	maxRows := (uintptr(len(buf)) - 4) / rowSize
	if uintptr(numEntries) > maxRows {
		numEntries = uint32(maxRows)
	}
	if numEntries == 0 {
		return 0
	}
	rows := unsafe.Slice((*mibUDPRowOwnerPID)(unsafe.Pointer(&buf[4])), numEntries)
	localIP = localIP.Unmap()

	var fallbackPID uint32
	for i := range rows {
		row := &rows[i]
		if ntohsPort(row.LocalPort) != localPort {
			continue
		}
		rowIP := ipv4FromDWORD(row.LocalAddr)
		if localIP.IsValid() && rowIP == localIP {
			return row.OwningPID
		}
		if rowIP.IsUnspecified() || fallbackPID == 0 {
			fallbackPID = row.OwningPID
		}
	}
	return fallbackPID
}

func findUDPv6OwnerPID(localIP netip.Addr, localPort uint16) uint32 {
	bufPtr, buf, ok := fetchSocketTable(procGetExtendedUdpTable, windows.AF_INET6, udpTableOwnerPIDAll)
	if !ok {
		return 0
	}
	defer socketTableBufPool.Put(bufPtr)
	if len(buf) < 4 {
		return 0
	}
	numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
	rowSize := unsafe.Sizeof(mibUDP6RowOwnerPID{})
	maxRows := (uintptr(len(buf)) - 4) / rowSize
	if uintptr(numEntries) > maxRows {
		numEntries = uint32(maxRows)
	}
	if numEntries == 0 {
		return 0
	}
	rows := unsafe.Slice((*mibUDP6RowOwnerPID)(unsafe.Pointer(&buf[4])), numEntries)

	var fallbackPID uint32
	for i := range rows {
		row := &rows[i]
		if ntohsPort(row.LocalPort) != localPort {
			continue
		}
		rowIP := netip.AddrFrom16(row.LocalAddr)
		if localIP.IsValid() && rowIP == localIP {
			return row.OwningPID
		}
		if rowIP.IsUnspecified() || fallbackPID == 0 {
			fallbackPID = row.OwningPID
		}
	}
	return fallbackPID
}

// MatchAppRule checks whether processPath matches an entry in appList (by full path or basename).
func MatchAppRule(processPath string, appList []string) bool {
	if processPath == "" || len(appList) == 0 {
		return false
	}
	normProc := strings.ToLower(strings.TrimSpace(processPath))
	baseIdx := strings.LastIndexAny(normProc, `\/`)
	procBase := normProc
	if baseIdx >= 0 {
		procBase = normProc[baseIdx+1:]
	}
	for _, entry := range appList {
		normEntry := strings.ToLower(strings.TrimSpace(entry))
		if normEntry == "" {
			continue
		}
		if normProc == normEntry || procBase == normEntry {
			return true
		}
	}
	return false
}
