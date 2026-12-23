//go:build windows

package wfp

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"golang.org/x/sys/windows"
)

const (
	ExpectedABIVersion uint32 = 2

	CodeOK                int32 = 0
	CodeInvalidArg        int32 = -1
	CodeBFENotRunning     int32 = -2
	CodeAccessDenied      int32 = -3
	CodeEngineOpen        int32 = -4
	CodeTransaction       int32 = -5
	CodeProvider          int32 = -6
	CodeSublayer          int32 = -7
	CodeFilterAdd         int32 = -8
	CodeFilterEnum        int32 = -9
	CodeAppID             int32 = -10
	CodeBufferTooSmall    int32 = -11
	CodeInternal          int32 = -12

	KillSwitchOff          uint32 = 0
	KillSwitchDynamic      uint32 = 1
	KillSwitchPermanent    uint32 = 2
	KillSwitchCloseDynamic uint32 = 3

	SplitDisabled uint32 = 0
	SplitExclude  uint32 = 1
	SplitInclude  uint32 = 2

	AFIPv4 uint32 = 4
	AFIPv6 uint32 = 6

	ProtoAny uint8 = 0
	ProtoTCP uint8 = 6
	ProtoUDP uint8 = 17

	LayerAleAuthConnectV4     uint32 = 1
	LayerAleAuthConnectV6     uint32 = 2
	LayerAleAuthRecvAcceptV4  uint32 = 3
	LayerAleAuthRecvAcceptV6  uint32 = 4

	ActionBlock  uint32 = 0
	ActionPermit uint32 = 1

	WeightDaemonApp   uint8 = 16
	WeightCoreAllow   uint8 = 15
	WeightLanAndSplit uint8 = 14
	WeightEndpoint    uint8 = 13
	WeightDNSResolver uint8 = 10
	WeightBlockOutDNS uint8 = 8
	WeightLAN         uint8 = 6
	WeightBlockIPv6   uint8 = 2
	WeightBlockAll    uint8 = 1
)

var (
	ErrDLLNotFound      = errors.New("aegis_wfp.dll not found")
	ErrABIMismatch      = errors.New("aegis_wfp.dll ABI version mismatch")
	ErrBFENotRunning    = errors.New("Windows Base Filtering Engine (BFE) is not running")
	ErrAccessDenied     = errors.New("administrator or SYSTEM elevation required for WFP operation")
	ErrMissingExports   = errors.New("aegis_wfp.dll is missing one or more required C ABI exports")
)

// RequiredExports lists every C symbol that MUST exist in aegis_wfp.dll.
var RequiredExports = []string{
	"AegisWfpGetAbiVersion",
	"AegisWfpCheckBfeRunning",
	"AegisWfpApplyPolicy",
	"AegisWfpRemovePermanentFilters",
	"AegisWfpRemoveAllObjects",
	"AegisWfpGetStatus",
	"AegisWfpGetLastErrorMessage",
	"AegisWfpDryRunPolicy",
}

// Raw ABI structs matching native/wfp/include/aegis_wfp.h identically on amd64.
type cEndpoint struct {
	AddressFamily uint32
	Address       [16]byte
	Port          uint16
	Protocol      uint8
	Reserved      uint8
}

type cDnsResolver struct {
	AddressFamily uint32
	Address       [16]byte
	PrefixLength  uint8
	Reserved      [3]byte
}

type cPolicy struct {
	StructSize          uint32
	KillSwitchMode      uint32
	AllowLan            uint32
	BlockIpv6Leaks      uint32
	BlockOutsideDns     uint32
	SplitTunnelMode     uint32
	TunInterfaceLuid    uint64
	DaemonAppPath       *uint16
	TunnelEndpoints     *cEndpoint
	TunnelEndpointCount uint32
	_pad1               uint32
	DnsResolvers        *cDnsResolver
	DnsResolverCount    uint32
	_pad2               uint32
	SplitAppPaths       **uint16
	SplitAppPathCount   uint32
	_pad3               uint32
}

type ApplyResult struct {
	AppliedRuleCount uint32
	RemovedRuleCount uint32
	SublayerWeight   uint32
	Win32Error       uint32
	IsPermanent      uint32
	Reserved         uint32
}

type Status struct {
	BFEServiceState      uint32
	DynamicSessionActive uint32
	DynamicFilterCount   uint32
	PermanentFilterCount uint32
	LastErrorCode        int32
	LastWin32Error       uint32
}

type PlannedRule struct {
	LayerID            uint32
	Action             uint32
	Weight             uint8
	Protocol           uint8
	RemotePort         uint16
	LocalPort          uint16
	HasRemoteAddress   uint8
	AddressFamily      uint8
	RemoteAddress      [16]byte
	RemotePrefixLen    uint8
	HasLocalInterface  uint8
	HasAppID           uint8
	Reserved           uint8
	_pad               uint32
	LocalInterfaceLuid uint64
	RuleNameRaw        [64]byte
}

func (r PlannedRule) Name() string {
	n := 0
	for n < len(r.RuleNameRaw) && r.RuleNameRaw[n] != 0 {
		n++
	}
	return string(r.RuleNameRaw[:n])
}

// Endpoint describes an allowed tunnel endpoint for Weight 13 permits.
type Endpoint struct {
	Addr     netip.Addr
	Port     uint16
	Protocol uint8 // ProtoUDP or ProtoTCP
}

// Resolver describes an allowed DNS resolver prefix for Weight 10 strict port-53 permits.
type Resolver struct {
	Prefix netip.Prefix
}

// PolicySpec is the ergonomic Go policy passed to ApplyPolicy or DryRunPolicy.
type PolicySpec struct {
	KillSwitchMode    config.KillSwitchMode
	PreservePermanent bool // When KillSwitchMode == Off, closes only dynamic session and leaves permanent filters armed.
	AllowLAN          bool
	BlockIPv6Leaks    bool
	BlockOutsideDNS   bool
	SplitTunnelMode   config.SplitTunnelMode
	TunInterfaceLUID  uint64
	DaemonAppPath     string
	TunnelEndpoints   []Endpoint
	DNSResolvers      []Resolver
	SplitAppPaths     []string
}

// Controller abstracts WFP operations for FSM orchestration & deterministic unit tests.
type Controller interface {
	CheckBFE() (uint32, error)
	ApplyPolicy(spec PolicySpec) (ApplyResult, error)
	RemovePermanentFilters() error
	RemoveAllObjects() error
	GetStatus() (Status, error)
}

// Engine holds a hardened handle to aegis_wfp.dll.
type Engine struct {
	mu      sync.Mutex
	dllPath string
	dll     *windows.DLL

	pGetAbiVersion         *windows.Proc
	pCheckBfeRunning       *windows.Proc
	pApplyPolicy           *windows.Proc
	pRemovePermanent       *windows.Proc
	pRemoveAllObjects      *windows.Proc
	pGetStatus             *windows.Proc
	pGetLastErrorMessage   *windows.Proc
	pDryRunPolicy          *windows.Proc
}

func isProcessElevated() bool {
	tok := windows.GetCurrentProcessToken()
	return tok.IsElevated()
}

func validateEnvDLLPath(raw string) (string, error) {
	if raw == "" {
		return "", ErrDLLNotFound
	}
	if strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("%w: invalid NUL byte in path", ErrDLLNotFound)
	}
	// Reject UNC and Win32 device paths.
	if strings.HasPrefix(raw, `\\`) || strings.HasPrefix(raw, `//`) {
		return "", fmt.Errorf("%w: UNC/device paths are not allowed", ErrDLLNotFound)
	}
	cleaned := filepath.Clean(raw)
	if len(cleaned) < 3 || !((cleaned[0] >= 'a' && cleaned[0] <= 'z') || (cleaned[0] >= 'A' && cleaned[0] <= 'Z')) || cleaned[1] != ':' || (cleaned[2] != '\\' && cleaned[2] != '/') {
		return "", fmt.Errorf("%w: AEGISWARP_WFP_DLL must be a local absolute path", ErrDLLNotFound)
	}
	if !strings.EqualFold(filepath.Base(cleaned), "aegis_wfp.dll") {
		return "", fmt.Errorf("%w: AEGISWARP_WFP_DLL must reference aegis_wfp.dll", ErrDLLNotFound)
	}
	fi, err := os.Lstat(cleaned)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() || (fi.Mode()&os.ModeSymlink != 0) {
		return "", fmt.Errorf("%w: AEGISWARP_WFP_DLL must be a regular non-symlink file", ErrDLLNotFound)
	}
	return cleaned, nil
}

// ResolveDLLPath locates aegis_wfp.dll strictly next to the running binary (or explicit override).
// In elevated/SYSTEM processes, AEGISWARP_WFP_DLL is ignored to prevent DLL hijacking via
// inherited or attacker-supplied environment variables.
func ResolveDLLPath(explicitPath string) (string, error) {
	if strings.TrimSpace(explicitPath) != "" {
		if _, err := os.Stat(explicitPath); err == nil {
			return explicitPath, nil
		}
		return "", fmt.Errorf("%w: %s", ErrDLLNotFound, explicitPath)
	}
	if !isProcessElevated() {
		if env := strings.TrimSpace(os.Getenv("AEGISWARP_WFP_DLL")); env != "" {
			if valid, err := validateEnvDLLPath(env); err == nil {
				return valid, nil
			}
		}
	}
	exe, err := os.Executable()
	if err == nil {
		cand := filepath.Join(filepath.Dir(exe), "aegis_wfp.dll")
		if _, statErr := os.Stat(cand); statErr == nil {
			return cand, nil
		}
	}
	return "", ErrDLLNotFound
}

// OpenEngine loads aegis_wfp.dll using hardened LoadLibraryExW flags and verifies all 8 exports + ABI v2.
func OpenEngine(explicitDLLPath string) (*Engine, error) {
	dllPath, err := ResolveDLLPath(explicitDLLPath)
	if err != nil {
		return nil, err
	}
	absPath, err := filepath.Abs(dllPath)
	if err != nil {
		return nil, err
	}

	// Hardened DLL loading: resolve imports ONLY from the DLL's own directory and System32.
	const flags = windows.LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | windows.LOAD_LIBRARY_SEARCH_SYSTEM32
	handle, err := windows.LoadLibraryEx(absPath, 0, flags)
	if err != nil {
		return nil, fmt.Errorf("LoadLibraryEx(%s) failed: %w", absPath, err)
	}
	dll := &windows.DLL{Name: absPath, Handle: handle}

	e := &Engine{dllPath: absPath, dll: dll}
	var missing []string
	find := func(name string) *windows.Proc {
		p, fErr := dll.FindProc(name)
		if fErr != nil {
			missing = append(missing, name)
			return nil
		}
		return p
	}

	e.pGetAbiVersion = find("AegisWfpGetAbiVersion")
	e.pCheckBfeRunning = find("AegisWfpCheckBfeRunning")
	e.pApplyPolicy = find("AegisWfpApplyPolicy")
	e.pRemovePermanent = find("AegisWfpRemovePermanentFilters")
	e.pRemoveAllObjects = find("AegisWfpRemoveAllObjects")
	e.pGetStatus = find("AegisWfpGetStatus")
	e.pGetLastErrorMessage = find("AegisWfpGetLastErrorMessage")
	e.pDryRunPolicy = find("AegisWfpDryRunPolicy")

	if len(missing) > 0 {
		_ = dll.Release()
		return nil, fmt.Errorf("%w: %s", ErrMissingExports, strings.Join(missing, ", "))
	}

	abi := e.ABIVersion()
	if abi != ExpectedABIVersion {
		_ = dll.Release()
		return nil, fmt.Errorf("%w: got %d want %d", ErrABIMismatch, abi, ExpectedABIVersion)
	}
	return e, nil
}

func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dll != nil {
		err := e.dll.Release()
		e.dll = nil
		return err
	}
	return nil
}

func (e *Engine) DLLPath() string { return e.dllPath }

func (e *Engine) ABIVersion() uint32 {
	r1, _, _ := e.pGetAbiVersion.Call()
	return uint32(r1)
}

func (e *Engine) LastErrorMessage() string {
	buf := make([]uint16, 512)
	r1, _, _ := e.pGetLastErrorMessage.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	if r1 == 0 {
		return ""
	}
	return windows.UTF16ToString(buf)
}

func (e *Engine) wrapCode(op string, code int32) error {
	if code == CodeOK {
		return nil
	}
	detail := e.LastErrorMessage()
	switch code {
	case CodeBFENotRunning:
		if detail != "" {
			return fmt.Errorf("%w: %s", ErrBFENotRunning, detail)
		}
		return ErrBFENotRunning
	case CodeAccessDenied:
		if detail != "" {
			return fmt.Errorf("%w: %s", ErrAccessDenied, detail)
		}
		return ErrAccessDenied
	default:
		if detail != "" {
			return fmt.Errorf("%s failed (code %d): %s", op, code, detail)
		}
		return fmt.Errorf("%s failed (code %d)", op, code)
	}
}

func (e *Engine) CheckBFE() (uint32, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var state uint32
	r1, _, _ := e.pCheckBfeRunning.Call(uintptr(unsafe.Pointer(&state)))
	code := int32(r1)
	return state, e.wrapCode("AegisWfpCheckBfeRunning", code)
}

type pinnedPolicy struct {
	raw        cPolicy
	daemonPtr  *uint16
	endpoints  []cEndpoint
	resolvers  []cDnsResolver
	splitUTF16 []*uint16
}

func buildCPolicy(spec PolicySpec) (*pinnedPolicy, error) {
	pp := &pinnedPolicy{}
	pp.raw.StructSize = uint32(unsafe.Sizeof(cPolicy{}))

	switch spec.KillSwitchMode {
	case config.KillSwitchOff, "":
		if spec.PreservePermanent {
			pp.raw.KillSwitchMode = KillSwitchCloseDynamic
		} else {
			pp.raw.KillSwitchMode = KillSwitchOff
		}
	case config.KillSwitchDynamic:
		pp.raw.KillSwitchMode = KillSwitchDynamic
	case config.KillSwitchPermanent:
		pp.raw.KillSwitchMode = KillSwitchPermanent
	default:
		return nil, fmt.Errorf("invalid kill switch mode: %s", spec.KillSwitchMode)
	}

	if spec.AllowLAN {
		pp.raw.AllowLan = 1
	}
	if spec.BlockIPv6Leaks {
		pp.raw.BlockIpv6Leaks = 1
	}
	if spec.BlockOutsideDNS {
		pp.raw.BlockOutsideDns = 1
	}
	switch spec.SplitTunnelMode {
	case config.SplitTunnelExclude:
		pp.raw.SplitTunnelMode = SplitExclude
	case config.SplitTunnelInclude:
		pp.raw.SplitTunnelMode = SplitInclude
	default:
		pp.raw.SplitTunnelMode = SplitDisabled
	}

	pp.raw.TunInterfaceLuid = spec.TunInterfaceLUID

	if spec.DaemonAppPath != "" {
		u16, err := windows.UTF16PtrFromString(spec.DaemonAppPath)
		if err != nil {
			return nil, err
		}
		pp.daemonPtr = u16
		pp.raw.DaemonAppPath = u16
	}

	if len(spec.TunnelEndpoints) > 0 {
		pp.endpoints = make([]cEndpoint, 0, len(spec.TunnelEndpoints))
		for _, ep := range spec.TunnelEndpoints {
			if !ep.Addr.IsValid() || ep.Port == 0 {
				continue
			}
			addr := ep.Addr.Unmap()
			var ce cEndpoint
			ce.Port = ep.Port
			ce.Protocol = ep.Protocol
			if ce.Protocol == 0 {
				ce.Protocol = ProtoUDP
			}
			if addr.Is4() {
				ce.AddressFamily = AFIPv4
				b4 := addr.As4()
				copy(ce.Address[:4], b4[:])
			} else {
				ce.AddressFamily = AFIPv6
				b16 := addr.As16()
				copy(ce.Address[:], b16[:])
			}
			pp.endpoints = append(pp.endpoints, ce)
		}
		if len(pp.endpoints) > 0 {
			pp.raw.TunnelEndpoints = &pp.endpoints[0]
			pp.raw.TunnelEndpointCount = uint32(len(pp.endpoints))
		}
	}

	if len(spec.DNSResolvers) > 0 {
		pp.resolvers = make([]cDnsResolver, 0, len(spec.DNSResolvers))
		for _, res := range spec.DNSResolvers {
			if !res.Prefix.IsValid() {
				continue
			}
			addr := res.Prefix.Addr().Unmap()
			bits := res.Prefix.Bits()
			var cr cDnsResolver
			if addr.Is4() {
				cr.AddressFamily = AFIPv4
				b4 := addr.As4()
				copy(cr.Address[:4], b4[:])
				if bits <= 0 || bits > 32 {
					bits = 32
				}
				cr.PrefixLength = uint8(bits)
			} else {
				cr.AddressFamily = AFIPv6
				b16 := addr.As16()
				copy(cr.Address[:], b16[:])
				if bits <= 0 || bits > 128 {
					bits = 128
				}
				cr.PrefixLength = uint8(bits)
			}
			pp.resolvers = append(pp.resolvers, cr)
		}
		if len(pp.resolvers) > 0 {
			pp.raw.DnsResolvers = &pp.resolvers[0]
			pp.raw.DnsResolverCount = uint32(len(pp.resolvers))
		}
	}

	if len(spec.SplitAppPaths) > 0 {
		pp.splitUTF16 = make([]*uint16, 0, len(spec.SplitAppPaths))
		for _, p := range spec.SplitAppPaths {
			if strings.TrimSpace(p) == "" {
				continue
			}
			u16, err := windows.UTF16PtrFromString(p)
			if err != nil {
				continue
			}
			pp.splitUTF16 = append(pp.splitUTF16, u16)
		}
		if len(pp.splitUTF16) > 0 {
			pp.raw.SplitAppPaths = &pp.splitUTF16[0]
			pp.raw.SplitAppPathCount = uint32(len(pp.splitUTF16))
		}
	}

	return pp, nil
}

// DryRunPolicy invokes the exact compiled C++ rule planner inside aegis_wfp.dll
// without opening a kernel WFP session (safe to run unprivileged in unit tests and --doctor).
func (e *Engine) DryRunPolicy(spec PolicySpec) ([]PlannedRule, error) {
	pp, err := buildCPolicy(spec)
	if err != nil {
		return nil, err
	}
	defer runtime.KeepAlive(pp)

	e.mu.Lock()
	defer e.mu.Unlock()

	var count uint32
	r1, _, _ := e.pDryRunPolicy.Call(
		uintptr(unsafe.Pointer(&pp.raw)),
		0,
		0,
		uintptr(unsafe.Pointer(&count)),
	)
	if code := int32(r1); code != CodeOK {
		return nil, e.wrapCode("AegisWfpDryRunPolicy(count)", code)
	}
	if count == 0 {
		return []PlannedRule{}, nil
	}
	rules := make([]PlannedRule, count)
	r2, _, _ := e.pDryRunPolicy.Call(
		uintptr(unsafe.Pointer(&pp.raw)),
		uintptr(unsafe.Pointer(&rules[0])),
		uintptr(count),
		uintptr(unsafe.Pointer(&count)),
	)
	if code := int32(r2); code != CodeOK {
		return nil, e.wrapCode("AegisWfpDryRunPolicy(fill)", code)
	}
	return rules[:count], nil
}

func (e *Engine) ApplyPolicy(spec PolicySpec) (ApplyResult, error) {
	pp, err := buildCPolicy(spec)
	if err != nil {
		return ApplyResult{}, err
	}
	defer runtime.KeepAlive(pp)

	e.mu.Lock()
	defer e.mu.Unlock()

	var res ApplyResult
	r1, _, _ := e.pApplyPolicy.Call(
		uintptr(unsafe.Pointer(&pp.raw)),
		uintptr(unsafe.Pointer(&res)),
	)
	code := int32(r1)
	return res, e.wrapCode("AegisWfpApplyPolicy", code)
}

func (e *Engine) RemovePermanentFilters() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	r1, _, _ := e.pRemovePermanent.Call()
	return e.wrapCode("AegisWfpRemovePermanentFilters", int32(r1))
}

func (e *Engine) RemoveAllObjects() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	r1, _, _ := e.pRemoveAllObjects.Call()
	return e.wrapCode("AegisWfpRemoveAllObjects", int32(r1))
}

func (e *Engine) GetStatus() (Status, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var st Status
	r1, _, _ := e.pGetStatus.Call(uintptr(unsafe.Pointer(&st)))
	return st, e.wrapCode("AegisWfpGetStatus", int32(r1))
}
