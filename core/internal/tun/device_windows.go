//go:build windows

package tun

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"golang.zx2c4.com/wintun"
)

const (
	AdapterName        = "AegisWarp TUN"
	AdapterTunnelType  = "AegisWarp-2"
	VirtualTunIP       = "10.64.0.1"
	VirtualTunCIDR     = "10.64.0.1/24"
	VirtualDNSIP       = "10.64.0.2"
	VirtualSurrogateIP = "10.64.0.3"
	VirtualTunIPv6     = "fd64::1"
	VirtualTunCIDRv6   = "fd64::1/120"
	VirtualDNSIPv6     = "fd64::2"
	WintunRingBytes    = 0x800000 // 8 MiB ring capacity
)

// Deterministic GUID for the AegisWarp-2 Wintun adapter so re-opening / cleanup is idempotent.
var adapterGUID = windows.GUID{
	Data1: 0xa7e2b610,
	Data2: 0x4d3e,
	Data3: 0x4b19,
	Data4: [8]byte{0x9f, 0x6a, 0x2a, 0x0e, 0x5c, 0x8b, 0x20, 0x01},
}

// RouteJournal records active Wintun routes on disk so --restore-internet can deterministically
// clean up after an abrupt power loss or process kill.
type RouteJournal struct {
	AdapterName string   `json:"adapter_name"`
	LUID        uint64   `json:"luid"`
	Routes      []string `json:"routes"`
}

// WintunDevice manages the real Wintun virtual network adapter, IP/DNS/route configuration,
// and packet ring session.
type WintunDevice struct {
	mu          sync.Mutex
	txMu        sync.RWMutex
	adapter     *wintun.Adapter
	session     wintun.Session
	luid        winipcfg.LUID
	mtu         int
	journalPath string
	closed      bool
}

var (
	wintunPreloadOnce sync.Once
	wintunPreloadErr  error
	modKernel32DLL    = windows.NewLazySystemDLL("kernel32.dll")
	procSetDefaultDir = modKernel32DLL.NewProc("SetDefaultDllDirectories")
)

// HardenAndVerifyWintunDLL configures hardened DLL search directories and verifies wintun.dll
// exists next to the executable before golang.zx2c4.com/wintun loads it.
func HardenAndVerifyWintunDLL() (string, error) {
	wintunPreloadOnce.Do(func() {
		// LOAD_LIBRARY_SEARCH_DEFAULT_DIRS = 0x00001000
		_, _, _ = procSetDefaultDir.Call(0x00001000)

		exe, err := os.Executable()
		if err != nil {
			wintunPreloadErr = err
			return
		}
		dllPath := filepath.Join(filepath.Dir(exe), "wintun.dll")
		if _, statErr := os.Stat(dllPath); statErr != nil {
			wintunPreloadErr = fmt.Errorf("wintun.dll missing at %s: %w", dllPath, statErr)
			return
		}
		// Preload from exact application directory so wintun's NewLazyDLL binds our staged DLL.
		_, err = windows.LoadLibraryEx(dllPath, 0, windows.LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
		if err != nil {
			wintunPreloadErr = fmt.Errorf("LoadLibraryEx(wintun.dll) failed: %w", err)
		}
	})
	exe, _ := os.Executable()
	return filepath.Join(filepath.Dir(exe), "wintun.dll"), wintunPreloadErr
}

// OpenWintunDevice creates (or re-opens) the AegisWarp TUN adapter, assigns 10.64.0.1/24,
// virtual DNS 10.64.0.2, MTU, and split default routes (0.0.0.0/1 + 128.0.0.0/1), and starts
// the Wintun ring session with IPv6 enabled.
func OpenWintunDevice(mtu int, journalPath string) (*WintunDevice, error) {
	return OpenWintunDeviceWithOptions(mtu, journalPath, true)
}

// OpenWintunDeviceWithOptions creates (or re-opens) the AegisWarp TUN adapter and configures
// IPv4 split default routes (0.0.0.0/1 + 128.0.0.0/1). Dual-stack IPv6 (fd64::1/120, fd64::2,
// ::/1 + 8000::/1) is ONLY provisioned when enableIPv6 is true (preventing IPv6 blackholing on
// IPv4-only NICs/ISPs or when BlockIPv6Leaks is active in FullAnycastPrivacy).
func OpenWintunDeviceWithOptions(mtu int, journalPath string, enableIPv6 bool) (*WintunDevice, error) {
	if _, err := HardenAndVerifyWintunDLL(); err != nil {
		return nil, err
	}
	if mtu < 1280 {
		mtu = 1280
	} else if mtu > 1500 {
		mtu = 1500
	}

	// Clean any stale previous instance with the same name first.
	if existing, err := wintun.OpenAdapter(AdapterName); err == nil && existing != nil {
		_ = existing.Close()
	}

	adapter, err := wintun.CreateAdapter(AdapterName, AdapterTunnelType, &adapterGUID)
	if err != nil {
		return nil, fmt.Errorf("wintun.CreateAdapter failed (elevation required?): %w", err)
	}

	luid := winipcfg.LUID(adapter.LUID())
	if err := configureAdapterIPAndRoutes(luid, mtu, journalPath, enableIPv6); err != nil {
		_ = adapter.Close()
		return nil, err
	}

	session, err := adapter.StartSession(WintunRingBytes)
	if err != nil {
		_ = luid.FlushRoutes(windows.AF_INET)
		_ = luid.FlushRoutes(windows.AF_INET6)
		_ = adapter.Close()
		return nil, fmt.Errorf("wintun.StartSession failed: %w", err)
	}

	return &WintunDevice{
		adapter:     adapter,
		session:     session,
		luid:        luid,
		mtu:         mtu,
		journalPath: journalPath,
	}, nil
}

func configureAdapterIPAndRoutes(luid winipcfg.LUID, mtu int, journalPath string, enableIPv6 bool) error {
	addrPrefix := netip.MustParsePrefix(VirtualTunCIDR)
	if err := luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{addrPrefix}); err != nil {
		return fmt.Errorf("SetIPAddresses(%s): %w", VirtualTunCIDR, err)
	}

	// Set virtual DNS IP directly on Wintun adapter (standard port 53 — ZERO NRPT hacks!).
	dnsIP := netip.MustParseAddr(VirtualDNSIP)
	if err := luid.SetDNS(windows.AF_INET, []netip.Addr{dnsIP}, nil); err != nil {
		return fmt.Errorf("SetDNS(%s): %w", VirtualDNSIP, err)
	}

	// Set interface MTU & metric 1 via MIB_IPINTERFACE_ROW so Windows Dnscache always
	// prioritizes Wintun 10.64.0.2 over physical Wi-Fi/Ethernet adapters (even 10GbE metric 5).
	ipif, err := luid.IPInterface(windows.AF_INET)
	if err == nil && ipif != nil {
		ipif.NLMTU = uint32(mtu)
		ipif.UseAutomaticMetric = false
		ipif.Metric = 1
		_ = ipif.Set()
	}

	// Add split default routes (0.0.0.0/1 + 128.0.0.0/1) to capture all IPv4 traffic
	// transparently while preserving the underlying physical NIC default route for bound sockets.
	r1 := netip.MustParsePrefix("0.0.0.0/1")
	r2 := netip.MustParsePrefix("128.0.0.0/1")
	nextHop := netip.MustParseAddr("0.0.0.0")

	if err := luid.AddRoute(r1, nextHop, 1); err != nil {
		return fmt.Errorf("AddRoute(0.0.0.0/1): %w", err)
	}
	if err := luid.AddRoute(r2, nextHop, 1); err != nil {
		_ = luid.DeleteRoute(r1, nextHop)
		return fmt.Errorf("AddRoute(128.0.0.0/1): %w", err)
	}

	routesRecorded := []string{"0.0.0.0/1", "128.0.0.0/1"}

	if enableIPv6 {
		// Dual-stack IPv6 capture (fd64::1/120, virtual DNS fd64::2, split ::/1 + 8000::/1)
		// ONLY when the active egress path genuinely supports global IPv6.
		v6Prefix := netip.MustParsePrefix(VirtualTunCIDRv6)
		if v6Err := luid.SetIPAddressesForFamily(windows.AF_INET6, []netip.Prefix{v6Prefix}); v6Err == nil {
			_ = luid.SetDNS(windows.AF_INET6, []netip.Addr{netip.MustParseAddr(VirtualDNSIPv6)}, nil)
			if ipif6, e6 := luid.IPInterface(windows.AF_INET6); e6 == nil && ipif6 != nil {
				ipif6.NLMTU = uint32(mtu)
				ipif6.UseAutomaticMetric = false
				ipif6.Metric = 1
				_ = ipif6.Set()
			}
			v6NextHop := netip.MustParseAddr("::")
			v6r1 := netip.MustParsePrefix("::/1")
			v6r2 := netip.MustParsePrefix("8000::/1")
			if e1 := luid.AddRoute(v6r1, v6NextHop, 1); e1 == nil {
				if e2 := luid.AddRoute(v6r2, v6NextHop, 1); e2 == nil {
					routesRecorded = append(routesRecorded, "::/1", "8000::/1")
				} else {
					_ = luid.DeleteRoute(v6r1, v6NextHop)
				}
			}
		}
	} else {
		// Ensure no stale IPv6 routes or DNS servers linger on the Wintun adapter when IPv4-only.
		_ = luid.FlushRoutes(windows.AF_INET6)
		_ = luid.FlushDNS(windows.AF_INET6)
	}

	if journalPath != "" {
		writeRouteJournal(journalPath, RouteJournal{
			AdapterName: AdapterName,
			LUID:        uint64(luid),
			Routes:      routesRecorded,
		})
	}
	return nil
}

func writeRouteJournal(path string, j RouteJournal) {
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	if data, err := json.MarshalIndent(j, "", "  "); err == nil {
		_ = os.WriteFile(path, data, 0o600)
	}
}

func (d *WintunDevice) LUID() uint64     { return uint64(d.luid) }
func (d *WintunDevice) MTU() int         { return d.mtu }
func (d *WintunDevice) Session() wintun.Session { return d.session }

// ReceivePacketZeroCopy returns a direct slice into the Wintun receive ring.
// Caller MUST call ReleaseReceivePacket(pkt) promptly after copying/injecting into gVisor.
func (d *WintunDevice) ReceivePacketZeroCopy() ([]byte, error) {
	return d.session.ReceivePacket()
}

// ReleaseReceivePacket releases a packet slice obtained from ReceivePacketZeroCopy.
func (d *WintunDevice) ReleaseReceivePacket(pkt []byte) {
	d.session.ReleaseReceivePacket(pkt)
}

func (d *WintunDevice) ReadPacket() ([]byte, error) {
	pkt, err := d.session.ReceivePacket()
	if err != nil {
		return nil, err
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	d.session.ReleaseReceivePacket(pkt)
	return cp, nil
}

// WritePacketFromFunc allocates a Wintun send ring slot of size totalLen and invokes fill(dst)
// to scatter-copy packet bytes directly into the ring with zero intermediate allocations.
func (d *WintunDevice) WritePacketFromFunc(totalLen int, fill func(dst []byte)) error {
	if totalLen <= 0 {
		return nil
	}
	d.txMu.RLock()
	defer d.txMu.RUnlock()
	if d.closed {
		return windows.ERROR_HANDLE_EOF
	}
	var buf []byte
	var err error
	for attempt := 0; attempt < 8; attempt++ {
		buf, err = d.session.AllocateSendPacket(totalLen)
		if err == nil {
			fill(buf)
			d.session.SendPacket(buf)
			return nil
		}
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			return err
		}
		// Ring transiently full during high-throughput burst: yield briefly so kernel drains
		// instead of triggering unnecessary TCP loss/retransmission on the local Wintun ring.
		if attempt < 4 {
			runtime.Gosched()
		} else {
			time.Sleep(250 * time.Microsecond)
		}
	}
	return err
}

func (d *WintunDevice) WritePacket(pkt []byte) error {
	if len(pkt) == 0 {
		return nil
	}
	return d.WritePacketFromFunc(len(pkt), func(dst []byte) {
		copy(dst, pkt)
	})
}

func (d *WintunDevice) ReadWaitEvent() windows.Handle {
	return d.session.ReadWaitEvent()
}

func (d *WintunDevice) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	// Block concurrent WritePacketFromFunc callers before ending the Wintun ring session.
	d.txMu.Lock()
	d.closed = true
	adapter := d.adapter
	session := d.session
	luid := d.luid
	journal := d.journalPath
	d.txMu.Unlock()
	d.mu.Unlock()

	session.End()
	_ = luid.FlushRoutes(windows.AF_INET)
	_ = luid.FlushDNS(windows.AF_INET)
	_ = luid.FlushRoutes(windows.AF_INET6)
	_ = luid.FlushDNS(windows.AF_INET6)
	var closeErr error
	if adapter != nil {
		closeErr = adapter.Close()
	}
	if journal != "" {
		_ = os.Remove(journal)
	}
	return closeErr
}

// CleanupOrphanedAdapterAndJournal removes any lingering AegisWarp TUN adapter and route journal.
func CleanupOrphanedAdapterAndJournal(journalPath string) (bool, error) {
	cleaned := false
	if journalPath != "" {
		if raw, err := os.ReadFile(journalPath); err == nil {
			var j RouteJournal
			if json.Unmarshal(raw, &j) == nil && j.LUID != 0 {
				luid := winipcfg.LUID(j.LUID)
				_ = luid.FlushRoutes(windows.AF_INET)
				_ = luid.FlushDNS(windows.AF_INET)
				_ = luid.FlushRoutes(windows.AF_INET6)
				_ = luid.FlushDNS(windows.AF_INET6)
				cleaned = true
			}
			_ = os.Remove(journalPath)
		}
	}

	if _, err := HardenAndVerifyWintunDLL(); err != nil {
		// If wintun.dll is not staged yet, nothing to open.
		return cleaned, nil
	}
	adapter, err := wintun.OpenAdapter(AdapterName)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return cleaned, nil
		}
		return cleaned, nil
	}
	luid := winipcfg.LUID(adapter.LUID())
	_ = luid.FlushRoutes(windows.AF_INET)
	_ = luid.FlushDNS(windows.AF_INET)
	_ = luid.FlushRoutes(windows.AF_INET6)
	_ = luid.FlushDNS(windows.AF_INET6)
	if err := adapter.Close(); err != nil {
		return cleaned, err
	}
	return true, nil
}
