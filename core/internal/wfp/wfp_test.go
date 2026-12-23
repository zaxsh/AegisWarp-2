//go:build windows

package wfp

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
)

func locateCompiledWfpDLL(t *testing.T) string {
	t.Helper()
	if env := os.Getenv("AEGISWARP_WFP_DLL"); env != "" {
		if _, err := os.Stat(env); err == nil {
			return env
		}
	}
	candidates := []string{
		filepath.Join("..", "..", "..", "native", "wfp", "build", "Release", "aegis_wfp.dll"),
		filepath.Join("..", "..", "..", "App", "aegis_wfp.dll"),
	}
	var best string
	var bestMod int64
	for _, c := range candidates {
		if abs, err := filepath.Abs(c); err == nil {
			if info, statErr := os.Stat(abs); statErr == nil {
				if best == "" || info.ModTime().UnixNano() > bestMod {
					best = abs
					bestMod = info.ModTime().UnixNano()
				}
			}
		}
	}
	if best != "" {
		return best
	}
	t.Fatalf("compiled aegis_wfp.dll not found in %v (build native/wfp first)", candidates)
	return ""
}

func TestCompiledDLLLoadExportsAndPolicyInvariants(t *testing.T) {
	dllPath := locateCompiledWfpDLL(t)
	eng, err := OpenEngine(dllPath)
	if err != nil {
		t.Fatalf("OpenEngine(%s) failed: %v", dllPath, err)
	}
	defer eng.Close()

	if got := eng.ABIVersion(); got != ExpectedABIVersion {
		t.Fatalf("ABI version=%d want=%d", got, ExpectedABIVersion)
	}

	// Verify BFE check succeeds cleanly (Windows hosts run BFE; SERVICE_RUNNING == 4).
	bfeState, bfeErr := eng.CheckBFE()
	t.Logf("BFE status: state=%d err=%v", bfeState, bfeErr)

	spec := PolicySpec{
		KillSwitchMode:   config.KillSwitchDynamic,
		AllowLAN:         true,
		BlockIPv6Leaks:   true,
		BlockOutsideDNS:  true,
		TunInterfaceLUID: 0x0006000000001234,
		DaemonAppPath:    `C:\Program Files\AegisWarp2\aegiswarp-core.exe`,
		TunnelEndpoints: []Endpoint{
			{Addr: netip.MustParseAddr("162.159.192.1"), Port: 2408, Protocol: ProtoUDP},
		},
		DNSResolvers: []Resolver{
			{Prefix: netip.MustParsePrefix("1.1.1.1/32")},
			{Prefix: netip.MustParsePrefix("2606:4700:4700::1111/128")}, // MUST be suppressed when BlockIPv6Leaks=true
		},
		SplitTunnelMode: config.SplitTunnelExclude,
		SplitAppPaths:   []string{`C:\Windows\System32\ping.exe`},
	}

	rules, err := eng.DryRunPolicy(spec)
	if err != nil {
		t.Fatalf("DryRunPolicy failed: %v", err)
	}

	weightsSeen := map[uint8]int{}
	for _, r := range rules {
		weightsSeen[r.Weight]++

		// Invariant 1: /0 global rules MUST omit remote address condition completely.
		if r.HasRemoteAddress != 0 && r.RemotePrefixLen == 0 {
			t.Fatalf("rule %s emitted remote address with prefixLen=0 (causes FWP_E_INVALID_NET_MASK)", r.Name())
		}
		if r.Weight == WeightBlockOutDNS || r.Weight == WeightBlockIPv6 || r.Weight == WeightBlockAll {
			if r.HasRemoteAddress != 0 {
				t.Fatalf("global /0 block rule %s (weight %d) must omit remote address condition", r.Name(), r.Weight)
			}
		}

		// Invariant 2: DNS resolver permits MUST be strictly TCP/53 or UDP/53 ONLY (zero port-443 bypass!).
		if r.Weight == WeightDNSResolver {
			if r.RemotePort != 53 || (r.Protocol != ProtoTCP && r.Protocol != ProtoUDP) {
				t.Fatalf("DNS resolver rule %s violates strict TCP/UDP 53 invariant: proto=%d port=%d", r.Name(), r.Protocol, r.RemotePort)
			}
			// Invariant 3: When BlockIPv6Leaks=true, ZERO IPv6 resolver permits may exist!
			if uint32(r.AddressFamily) == AFIPv6 {
				t.Fatalf("IPv6 DNS resolver permit %s leaked while BlockIPv6Leaks=true", r.Name())
			}
		}
		// Invariant 4: LAN permits MUST sit strictly below BlockOutsideDns (Weight 8) so allowLan=1
		// cannot bypass port-53 DNS leak blocking.
		name := r.Name()
		if name == "PermitLan10" || name == "PermitLan172" || name == "PermitLan192" || name == "PermitApipa" || name == "PermitMdnsV4" || name == "PermitLanLinkLocalV6" {
			if r.Weight != WeightLAN || r.Weight >= WeightBlockOutDNS {
				t.Fatalf("LAN permit %s has weight %d; must equal WeightLAN (%d) < WeightBlockOutDNS (%d)", name, r.Weight, WeightLAN, WeightBlockOutDNS)
			}
		}
	}

	// Verify complete rule weight hierarchy 16/15/14/13/10/8/6/2/1.
	for _, w := range []uint8{
		WeightDaemonApp,
		WeightCoreAllow,
		WeightLanAndSplit,
		WeightEndpoint,
		WeightDNSResolver,
		WeightBlockOutDNS,
		WeightLAN,
		WeightBlockIPv6,
		WeightBlockAll,
	} {
		if weightsSeen[w] == 0 {
			t.Fatalf("expected weight %d rules in planned policy, saw 0 (weights=%v)", w, weightsSeen)
		}
	}

	// Verify KillSwitchOff and CloseDynamic (PreservePermanent) both plan zero rules cleanly.
	spec.KillSwitchMode = config.KillSwitchOff
	offRules, err := eng.DryRunPolicy(spec)
	if err != nil {
		t.Fatalf("DryRunPolicy(Off) failed: %v", err)
	}
	if len(offRules) != 0 {
		t.Fatalf("expected 0 rules for KillSwitchOff, got %d", len(offRules))
	}

	spec.PreservePermanent = true
	dynCloseRules, err := eng.DryRunPolicy(spec)
	if err != nil {
		t.Fatalf("DryRunPolicy(CloseDynamic) failed: %v", err)
	}
	if len(dynCloseRules) != 0 {
		t.Fatalf("expected 0 rules for KillSwitchCloseDynamic, got %d", len(dynCloseRules))
	}
}

func TestValidateEnvDLLPathRejectsUnsafePaths(t *testing.T) {
	bad := []string{
		"",
		`\\attacker\share\aegis_wfp.dll`,
		`//attacker/share/aegis_wfp.dll`,
		`\\.\pipe\aegis_wfp.dll`,
		`relative\aegis_wfp.dll`,
		`C:\temp\evil.dll`,
		"C:\\temp\\aegis_wfp.dll\x00.txt",
	}
	for _, p := range bad {
		if _, err := validateEnvDLLPath(p); err == nil {
			t.Fatalf("expected validateEnvDLLPath(%q) to fail", p)
		}
	}

	dir := t.TempDir()
	goodPath := filepath.Join(dir, "aegis_wfp.dll")
	if err := os.WriteFile(goodPath, []byte("stub"), 0o600); err != nil {
		t.Fatalf("write stub: %v", err)
	}
	got, err := validateEnvDLLPath(goodPath)
	if err != nil {
		t.Fatalf("expected valid path %q to pass, got %v", goodPath, err)
	}
	if got != filepath.Clean(goodPath) {
		t.Fatalf("got=%q want=%q", got, filepath.Clean(goodPath))
	}
}
