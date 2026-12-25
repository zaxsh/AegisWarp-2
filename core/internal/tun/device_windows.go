//go:build windows

package tun

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
	enableIPv6  bool
	journalPath string
	closed      bool
}

// DataPlaneHealth summarizes whether the expected AegisWarp TUN adapter, split routes,
// and virtual DNS server are currently present in the Windows network stack.
type DataPlaneHealth struct {
	AdapterPresent bool `json:"adapter_present"`
	AdapterUp      bool `json:"adapter_up"`
	HasIPv4Route1  bool `json:"has_ipv4_route_0_1"`
	HasIPv4Route2  bool `json:"has_ipv4_route_128_1"`
	HasIPv4DNS     bool `json:"has_ipv4_dns"`
	ExpectIPv6     bool `json:"expect_ipv6"`
	HasIPv6Route1  bool `json:"has_ipv6_route_0_1,omitempty"`
	HasIPv6Route2  bool `json:"has_ipv6_route_8000_1,omitempty"`
	HasIPv6DNS     bool `json:"has_ipv6_dns,omitempty"`
}

func (h DataPlaneHealth) Healthy() bool {
	if !h.AdapterPresent || !h.AdapterUp || !h.HasIPv4Route1 || !h.HasIPv4Route2 || !h.HasIPv4DNS {
		return false
	}
	if h.ExpectIPv6 && (!h.HasIPv6Route1 || !h.HasIPv6Route2 || !h.HasIPv6DNS) {
		return false
	}
	return true
}

func (h DataPlaneHealth) MissingSummary() string {
	var missing []string
	if !h.AdapterPresent {
		return "adapter AegisWarp TUN missing"
	}
	if !h.AdapterUp {
		missing = append(missing, "adapter not UP")
	}
	if !h.HasIPv4Route1 {
		missing = append(missing, "route 0.0.0.0/1")
	}
	if !h.HasIPv4Route2 {
		missing = append(missing, "route 128.0.0.0/1")
	}
	if !h.HasIPv4DNS {
		missing = append(missing, "DNS "+VirtualDNSIP)
	}
	if h.ExpectIPv6 {
		if !h.HasIPv6Route1 {
			missing = append(missing, "route ::/1")
		}
		if !h.HasIPv6Route2 {
			missing = append(missing, "route 8000::/1")
		}
		if !h.HasIPv6DNS {
			missing = append(missing, "DNS "+VirtualDNSIPv6)
		}
	}
	return strings.Join(missing, ", ")
}

var (
	wintunPreloadOnce     sync.Once
	wintunPreloadErr      error
	wintunLifecycleMu     sync.Mutex
	wintunLastClosedAt    time.Time
	wintunPreferFreshGUID bool
	modKernel32DLL        = windows.NewLazySystemDLL("kernel32.dll")
	procSetDefaultDir     = modKernel32DLL.NewProc("SetDefaultDllDirectories")
)

const wintunPnPSettleDelay = 250 * time.Millisecond

type wintunAdapterOps struct {
	openAdapter   func(name string) (*wintun.Adapter, error)
	createAdapter func(name, tunnelType string, requestedGUID *windows.GUID) (*wintun.Adapter, error)
	closeAdapter  func(a *wintun.Adapter) error
	settleDelay   time.Duration
}

func defaultWintunAdapterOps() wintunAdapterOps {
	return wintunAdapterOps{
		openAdapter:   wintun.OpenAdapter,
		createAdapter: wintun.CreateAdapter,
		closeAdapter: func(a *wintun.Adapter) error {
			if a == nil {
				return nil
			}
			return a.Close()
		},
		settleDelay: wintunPnPSettleDelay,
	}
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func formatWintunCreateError(err error, triedFallback bool) error {
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return fmt.Errorf("wintun.CreateAdapter failed (elevation required): %w", err)
	}
	if triedFallback {
		return fmt.Errorf("wintun.CreateAdapter failed (Windows PnP/Wintun driver rejected deterministic and fresh adapter GUIDs): %w", err)
	}
	return fmt.Errorf("wintun.CreateAdapter failed: %w", err)
}

// createAdapterWithFallback attempts to create the Wintun adapter using the deterministic GUID first
// (keeping Windows NLA profiles stable). If Windows PnP/NDIS wedges that specific SWD\Wintun\{GUID}
// device node (e.g. Kernel-PnP Event 411 Problem 0x1F / 0xC00002F0 -> 15s WaitForInterface timeout
// returning ERROR_FILE_NOT_FOUND), it cleans any residual node and retries once with a fresh
// system-assigned GUID (nil) so connectivity recovers immediately instead of looping for minutes.
func createAdapterWithFallback(
	ctx context.Context,
	ops wintunAdapterOps,
	name string,
	tunnelType string,
	preferredGUID *windows.GUID,
) (*wintun.Adapter, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	settle := ops.settleDelay
	if settle <= 0 {
		settle = wintunPnPSettleDelay
	}

	// Clean any stale previous instance with the same name first and allow Windows PnP/NDIS to settle.
	if existing, err := ops.openAdapter(name); err == nil && existing != nil {
		_ = ops.closeAdapter(existing)
		if err := sleepContext(ctx, settle); err != nil {
			return nil, false, err
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, false, err
	}

	adapter, err := ops.createAdapter(name, tunnelType, preferredGUID)
	if err == nil {
		return adapter, false, nil
	}

	// Permission errors will not be fixed by switching GUIDs — fail fast with an accurate elevation hint.
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) || preferredGUID == nil {
		return nil, false, formatWintunCreateError(err, false)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, false, ctxErr
	}

	log.Printf("Wintun deterministic GUID CreateAdapter failed (%v); retrying with fresh system-assigned GUID", err)
	if existing, openErr := ops.openAdapter(name); openErr == nil && existing != nil {
		_ = ops.closeAdapter(existing)
	}
	if sleepErr := sleepContext(ctx, settle); sleepErr != nil {
		return nil, false, sleepErr
	}

	adapter, fallbackErr := ops.createAdapter(name, tunnelType, nil)
	if fallbackErr != nil {
		return nil, true, formatWintunCreateError(fallbackErr, true)
	}
	log.Printf("Wintun adapter created via fresh system-assigned GUID fallback")
	return adapter, true, nil
}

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
	return OpenWintunDeviceContext(context.Background(), mtu, journalPath, enableIPv6)
}

// OpenWintunDeviceContext is the context-aware, serialized Wintun bring-up path used by LiveRuntimeDriver.
func OpenWintunDeviceContext(ctx context.Context, mtu int, journalPath string, enableIPv6 bool) (*WintunDevice, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := HardenAndVerifyWintunDLL(); err != nil {
		return nil, err
	}
	if mtu < 1280 {
		mtu = 1280
	} else if mtu > 1500 {
		mtu = 1500
	}

	wintunLifecycleMu.Lock()
	defer wintunLifecycleMu.Unlock()

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// If we just closed an adapter (e.g. rapid mode switch / reconnect), give Windows PnP/NDIS
	// a brief teardown window before re-creating the same SWD\Wintun\{GUID} device node.
	if !wintunLastClosedAt.IsZero() {
		if remaining := wintunPnPSettleDelay - time.Since(wintunLastClosedAt); remaining > 0 {
			if err := sleepContext(ctx, remaining); err != nil {
				return nil, err
			}
		}
	}

	var preferredGUID *windows.GUID = &adapterGUID
	if wintunPreferFreshGUID {
		preferredGUID = nil
	}
	adapter, usedFallback, err := createAdapterWithFallback(ctx, defaultWintunAdapterOps(), AdapterName, AdapterTunnelType, preferredGUID)
	if err != nil {
		return nil, err
	}
	if usedFallback {
		// Avoid repeatedly paying the 15s deterministic-GUID PnP timeout on subsequent reconnects.
		wintunPreferFreshGUID = true
	}

	luid := winipcfg.LUID(adapter.LUID())
	if err := configureAdapterIPAndRoutes(luid, mtu, journalPath, enableIPv6); err != nil {
		_ = adapter.Close()
		wintunLastClosedAt = time.Now()
		return nil, err
	}

	session, err := adapter.StartSession(WintunRingBytes)
	if err != nil {
		_ = luid.FlushRoutes(windows.AF_INET)
		_ = luid.FlushDNS(windows.AF_INET)
		_ = luid.FlushRoutes(windows.AF_INET6)
		_ = luid.FlushDNS(windows.AF_INET6)
		if journalPath != "" {
			_ = os.Remove(journalPath)
		}
		_ = adapter.Close()
		wintunLastClosedAt = time.Now()
		return nil, fmt.Errorf("wintun.StartSession failed: %w", err)
	}

	return &WintunDevice{
		adapter:     adapter,
		session:     session,
		luid:        luid,
		mtu:         mtu,
		enableIPv6:  enableIPv6,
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
func (d *WintunDevice) EnableIPv6() bool { return d.enableIPv6 }
func (d *WintunDevice) Session() wintun.Session { return d.session }

// InspectDataPlane verifies that this active Wintun adapter is UP with all expected
// split default routes and virtual DNS entries still intact in Windows.
func (d *WintunDevice) InspectDataPlane() (DataPlaneHealth, error) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return DataPlaneHealth{ExpectIPv6: d.enableIPv6}, windows.ERROR_HANDLE_EOF
	}
	luid := uint64(d.luid)
	expectV6 := d.enableIPv6
	d.mu.Unlock()
	return InspectAdapterDataPlane(luid, expectV6)
}

// EnsureRoutesAndDNS idempotently re-applies missing IP/DNS/metric/split-default routes
// on the live Wintun adapter without tearing down the packet ring session.
func (d *WintunDevice) EnsureRoutesAndDNS() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return windows.ERROR_HANDLE_EOF
	}
	luid := d.luid
	mtu := d.mtu
	journalPath := d.journalPath
	enableV6 := d.enableIPv6
	d.mu.Unlock()

	if err := ensureAdapterIPAndRoutes(luid, mtu, journalPath, enableV6); err != nil {
		return err
	}
	return nil
}

func ensureAdapterIPAndRoutes(luid winipcfg.LUID, mtu int, journalPath string, enableIPv6 bool) error {
	addrPrefix := netip.MustParsePrefix(VirtualTunCIDR)
	if err := luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{addrPrefix}); err != nil {
		return fmt.Errorf("SetIPAddresses(%s): %w", VirtualTunCIDR, err)
	}
	dnsIP := netip.MustParseAddr(VirtualDNSIP)
	if err := luid.SetDNS(windows.AF_INET, []netip.Addr{dnsIP}, nil); err != nil {
		return fmt.Errorf("SetDNS(%s): %w", VirtualDNSIP, err)
	}
	if ipif, err := luid.IPInterface(windows.AF_INET); err == nil && ipif != nil {
		ipif.NLMTU = uint32(mtu)
		ipif.UseAutomaticMetric = false
		ipif.Metric = 1
		_ = ipif.Set()
	}

	addIdempotent := func(pfx netip.Prefix, nh netip.Addr) error {
		err := luid.AddRoute(pfx, nh, 1)
		if err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			return err
		}
		return nil
	}

	v4NextHop := netip.MustParseAddr("0.0.0.0")
	if err := addIdempotent(netip.MustParsePrefix("0.0.0.0/1"), v4NextHop); err != nil {
		return fmt.Errorf("AddRoute(0.0.0.0/1): %w", err)
	}
	if err := addIdempotent(netip.MustParsePrefix("128.0.0.0/1"), v4NextHop); err != nil {
		return fmt.Errorf("AddRoute(128.0.0.0/1): %w", err)
	}
	routesRecorded := []string{"0.0.0.0/1", "128.0.0.0/1"}

	if enableIPv6 {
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
			if e1 := addIdempotent(netip.MustParsePrefix("::/1"), v6NextHop); e1 == nil {
				if e2 := addIdempotent(netip.MustParsePrefix("8000::/1"), v6NextHop); e2 == nil {
					routesRecorded = append(routesRecorded, "::/1", "8000::/1")
				}
			}
		}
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

// InspectAdapterDataPlane reads live interface status, routes, and DNS servers for the given LUID.
// Safe to invoke from non-elevated processes (does not open a Wintun driver handle).
func InspectAdapterDataPlane(rawLUID uint64, expectIPv6 bool) (DataPlaneHealth, error) {
	h := DataPlaneHealth{ExpectIPv6: expectIPv6}
	if rawLUID == 0 {
		return h, nil
	}
	luid := winipcfg.LUID(rawLUID)
	ifRow, err := luid.Interface()
	if err != nil || ifRow == nil {
		return h, err
	}
	h.AdapterPresent = true
	h.AdapterUp = ifRow.OperStatus == winipcfg.IfOperStatusUp

	v4R1 := netip.MustParsePrefix("0.0.0.0/1")
	v4R2 := netip.MustParsePrefix("128.0.0.0/1")
	if routes4, rErr := winipcfg.GetIPForwardTable2(windows.AF_INET); rErr == nil {
		for _, r := range routes4 {
			if r.InterfaceLUID != luid {
				continue
			}
			pfx := r.DestinationPrefix.Prefix()
			if pfx == v4R1 {
				h.HasIPv4Route1 = true
			} else if pfx == v4R2 {
				h.HasIPv4Route2 = true
			}
		}
	}

	wantDNS4 := netip.MustParseAddr(VirtualDNSIP)
	wantDNS6 := netip.MustParseAddr(VirtualDNSIPv6)
	if dnsList, dErr := luid.DNS(); dErr == nil {
		for _, ip := range dnsList {
			u := ip.Unmap()
			if u == wantDNS4 {
				h.HasIPv4DNS = true
			} else if u == wantDNS6 {
				h.HasIPv6DNS = true
			}
		}
	}

	if expectIPv6 {
		v6R1 := netip.MustParsePrefix("::/1")
		v6R2 := netip.MustParsePrefix("8000::/1")
		if routes6, rErr := winipcfg.GetIPForwardTable2(windows.AF_INET6); rErr == nil {
			for _, r := range routes6 {
				if r.InterfaceLUID != luid {
					continue
				}
				pfx := r.DestinationPrefix.Prefix()
				if pfx == v6R1 {
					h.HasIPv6Route1 = true
				} else if pfx == v6R2 {
					h.HasIPv6Route2 = true
				}
			}
		}
	}

	return h, nil
}

// InspectAdapterDataPlaneByName locates an adapter by FriendlyName via GetAdaptersAddresses
// (works non-elevated for --doctor) and checks its live split routes and virtual DNS.
func InspectAdapterDataPlaneByName(name string, expectIPv6 bool) (DataPlaneHealth, uint64, error) {
	if strings.TrimSpace(name) == "" {
		name = AdapterName
	}
	addrs, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagDefault)
	if err != nil {
		return DataPlaneHealth{ExpectIPv6: expectIPv6}, 0, err
	}
	for _, a := range addrs {
		if strings.EqualFold(strings.TrimSpace(a.FriendlyName()), name) {
			luid := uint64(a.LUID)
			h, iErr := InspectAdapterDataPlane(luid, expectIPv6)
			return h, luid, iErr
		}
	}
	return DataPlaneHealth{ExpectIPv6: expectIPv6}, 0, nil
}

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
		wintunLifecycleMu.Lock()
		closeErr = adapter.Close()
		wintunLastClosedAt = time.Now()
		wintunLifecycleMu.Unlock()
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
	wintunLifecycleMu.Lock()
	defer wintunLifecycleMu.Unlock()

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
		wintunLastClosedAt = time.Now()
		return cleaned, err
	}
	wintunLastClosedAt = time.Now()
	return true, nil
}
