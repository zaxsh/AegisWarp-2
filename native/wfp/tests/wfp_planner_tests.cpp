#include "aegis_wfp.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

int gFailures = 0;

void Expect(bool cond, const char* msg) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", msg);
        ++gFailures;
    }
}

AegisWfpPolicy MakeFullPolicy(bool blockIpv6, bool allowLan) {
    AegisWfpPolicy p{};
    p.structSize = sizeof(AegisWfpPolicy);
    p.killSwitchMode = AEGIS_KS_DYNAMIC;
    p.allowLan = allowLan ? 1u : 0u;
    p.blockIpv6Leaks = blockIpv6 ? 1u : 0u;
    p.blockOutsideDns = 1u;
    p.tunInterfaceLuid = 0x0006000000000042ULL;
    p.daemonAppPath = L"C:\\Program Files\\AegisWarp2\\aegiswarp-core.exe";
    return p;
}

void TestAbiAndBfeCheck() {
    Expect(AegisWfpGetAbiVersion() == AEGIS_WFP_ABI_VERSION, "ABI version mismatch");
    uint32_t bfeState = 0;
    int32_t rc = AegisWfpCheckBfeRunning(&bfeState);
    Expect(rc == AEGIS_WFP_OK || rc == AEGIS_WFP_ERR_BFE_NOT_RUNNING || rc == AEGIS_WFP_ERR_ACCESS_DENIED,
           "BFE check returned unexpected status");
}

void TestStrictWeightHierarchyAndZeroMaskOmission() {
    AegisWfpPolicy policy = MakeFullPolicy(true, true);

    AegisWfpEndpoint ep{};
    ep.addressFamily = AEGIS_AF_IPV4;
    ep.address[0] = 162; ep.address[1] = 159; ep.address[2] = 192; ep.address[3] = 1;
    ep.port = 2408;
    ep.protocol = AEGIS_PROTO_UDP;
    policy.tunnelEndpoints = &ep;
    policy.tunnelEndpointCount = 1;

    AegisWfpDnsResolver resolvers[2]{};
    // IPv4 resolver: 1.1.1.1
    resolvers[0].addressFamily = AEGIS_AF_IPV4;
    resolvers[0].address[0] = 1; resolvers[0].address[1] = 1; resolvers[0].address[2] = 1; resolvers[0].address[3] = 1;
    resolvers[0].prefixLength = 32;
    // IPv6 resolver: 2606:4700:4700::1111 (MUST be suppressed when blockIpv6Leaks == 1)
    resolvers[1].addressFamily = AEGIS_AF_IPV6;
    resolvers[1].address[0] = 0x26; resolvers[1].address[1] = 0x06;
    resolvers[1].address[2] = 0x47; resolvers[1].address[3] = 0x00;
    resolvers[1].address[4] = 0x47; resolvers[1].address[5] = 0x00;
    resolvers[1].address[14] = 0x11; resolvers[1].address[15] = 0x11;
    resolvers[1].prefixLength = 128;
    policy.dnsResolvers = resolvers;
    policy.dnsResolverCount = 2;

    const wchar_t* splitApp = L"C:\\Windows\\System32\\ping.exe";
    policy.splitTunnelMode = AEGIS_SPLIT_EXCLUDE;
    policy.splitAppPaths = &splitApp;
    policy.splitAppPathCount = 1;

    uint32_t count = 0;
    Expect(AegisWfpDryRunPolicy(&policy, nullptr, 0, &count) == AEGIS_WFP_OK, "DryRun count failed");
    Expect(count > 10, "Expected >10 planned rules");

    std::vector<AegisWfpPlannedRule> rules(count);
    Expect(AegisWfpDryRunPolicy(&policy, rules.data(), count, &count) == AEGIS_WFP_OK, "DryRun fetch failed");

    bool seen16 = false, seen15 = false, seen14 = false, seen13 = false;
    bool seen10Udp53 = false, seen10Tcp53 = false, seen8 = false, seen6Lan = false, seen2Out = false, seen2In = false, seen1 = false;
    bool seenLoopbackV6In = false;

    for (const auto& r : rules) {
        // Invariant: No /0 remote address condition is ever emitted.
        if (r.hasRemoteAddress != 0) {
            Expect(r.remotePrefixLen > 0, "Remote address rule must have non-zero prefixLen");
        }
        if (r.weight == AEGIS_WEIGHT_DAEMON_APP) {
            seen16 = true;
            Expect(r.action == AEGIS_ACTION_PERMIT && r.hasAppId == 1, "Weight 16 must permit daemon app");
        }
        if (r.weight == AEGIS_WEIGHT_CORE_ALLOW) {
            seen15 = true;
            if (r.layerId == AEGIS_LAYER_ALE_AUTH_RECV_ACCEPT_V6) {
                seenLoopbackV6In = true;
            }
        }
        if (r.weight == AEGIS_WEIGHT_LAN_AND_SPLIT) {
            seen14 = true;
            Expect(r.hasAppId == 1, "Weight 14 must contain only split-exclude app permits");
        }
        if (r.weight == AEGIS_WEIGHT_LAN) {
            seen6Lan = true;
            Expect(r.action == AEGIS_ACTION_PERMIT, "Weight 6 LAN rule must be permit");
            Expect(r.weight < AEGIS_WEIGHT_BLOCK_OUT_DNS && r.weight > AEGIS_WEIGHT_BLOCK_IPV6,
                   "LAN permits must sit strictly below BlockOutsideDns and above BlockIpv6");
        }
        if (std::strncmp(r.ruleName, "PermitLan", 9) == 0 ||
            std::strcmp(r.ruleName, "PermitApipa") == 0 ||
            std::strcmp(r.ruleName, "PermitMdnsV4") == 0) {
            Expect(r.weight == AEGIS_WEIGHT_LAN, "LAN permit must not outrank BlockOutsideDns (Weight 8)");
        }
        if (r.weight == AEGIS_WEIGHT_ENDPOINT) {
            seen13 = true;
            Expect(r.remotePort == 2408 && r.protocol == AEGIS_PROTO_UDP, "Weight 13 endpoint mismatch");
        }
        if (r.weight == AEGIS_WEIGHT_DNS_RESOLVER) {
            // Strictly TCP/53 or UDP/53 ONLY — never port=0 or protocol=any.
            Expect(r.remotePort == 53, "DNS resolver permit must be strictly port 53");
            Expect(r.protocol == AEGIS_PROTO_UDP || r.protocol == AEGIS_PROTO_TCP, "DNS resolver permit must be UDP or TCP");
            // When blockIpv6Leaks == true, ZERO IPv6 resolver permits may be emitted!
            Expect(r.addressFamily == AEGIS_AF_IPV4, "IPv6 DNS resolver permit leaked when blockIpv6Leaks=true");
            if (r.protocol == AEGIS_PROTO_UDP) seen10Udp53 = true;
            if (r.protocol == AEGIS_PROTO_TCP) seen10Tcp53 = true;
        }
        if (r.weight == AEGIS_WEIGHT_BLOCK_OUT_DNS) {
            seen8 = true;
            Expect(r.action == AEGIS_ACTION_BLOCK && r.remotePort == 53, "Weight 8 must block port 53");
            Expect(r.hasRemoteAddress == 0, "Weight 8 global /0 block must omit remote address condition");
        }
        if (r.weight == AEGIS_WEIGHT_BLOCK_IPV6) {
            Expect(r.action == AEGIS_ACTION_BLOCK && r.hasRemoteAddress == 0, "Weight 2 IPv6 block must omit remote address");
            if (r.layerId == AEGIS_LAYER_ALE_AUTH_CONNECT_V6) seen2Out = true;
            if (r.layerId == AEGIS_LAYER_ALE_AUTH_RECV_ACCEPT_V6) seen2In = true;
        }
        if (r.weight == AEGIS_WEIGHT_BLOCK_ALL) {
            seen1 = true;
            Expect(r.action == AEGIS_ACTION_BLOCK && r.hasRemoteAddress == 0, "Weight 1 catch-all must omit remote address");
        }
    }

    Expect(seen16, "Missing Weight 16 daemon permit");
    Expect(seen15, "Missing Weight 15 core permits");
    Expect(seenLoopbackV6In, "Missing Weight 15 inbound IPv6 loopback permit");
    Expect(seen14, "Missing Weight 14 split-exclude permit");
    Expect(seen13, "Missing Weight 13 tunnel endpoint permit");
    Expect(seen10Udp53 && seen10Tcp53, "Missing Weight 10 strict UDP/53 + TCP/53 resolver permits");
    Expect(seen8, "Missing Weight 8 outside DNS block");
    Expect(seen6Lan, "Missing Weight 6 LAN permits");
    Expect(seen2Out && seen2In, "Missing Weight 2 IPv6 connect + recv_accept leak blocks");
    Expect(seen1, "Missing Weight 1 catch-all outbound block");
}

void TestIpv6PrefixHostBitMaskingWhenIpv6Allowed() {
    AegisWfpPolicy policy = MakeFullPolicy(false, false);

    // Supply an unmasked IPv6 /64 prefix with dirty host bits set (all 0xFF).
    AegisWfpDnsResolver res{};
    res.addressFamily = AEGIS_AF_IPV6;
    for (int i = 0; i < 16; ++i) res.address[i] = 0xFF;
    res.prefixLength = 64;
    policy.dnsResolvers = &res;
    policy.dnsResolverCount = 1;

    uint32_t count = 0;
    Expect(AegisWfpDryRunPolicy(&policy, nullptr, 0, &count) == AEGIS_WFP_OK, "DryRun IPv6 count failed");
    std::vector<AegisWfpPlannedRule> rules(count);
    Expect(AegisWfpDryRunPolicy(&policy, rules.data(), count, &count) == AEGIS_WFP_OK, "DryRun IPv6 fetch failed");

    bool checkedV6Resolver = false;
    for (const auto& r : rules) {
        if (r.weight == AEGIS_WEIGHT_DNS_RESOLVER && r.addressFamily == AEGIS_AF_IPV6) {
            checkedV6Resolver = true;
            Expect(r.remotePrefixLen == 64, "Expected /64 prefix");
            for (int i = 0; i < 8; ++i) {
                Expect(r.remoteAddress[i] == 0xFF, "Network bits unexpectedly cleared");
            }
            for (int i = 8; i < 16; ++i) {
                Expect(r.remoteAddress[i] == 0x00, "Host bits beyond prefixLength were NOT masked to 0");
            }
        }
        Expect(r.weight != AEGIS_WEIGHT_BLOCK_IPV6, "Weight 2 IPv6 block should not exist when blockIpv6Leaks=false");
    }
    Expect(checkedV6Resolver, "IPv6 resolver rule missing when blockIpv6Leaks=false");
}

void TestKillSwitchOffProducesZeroRules() {
    AegisWfpPolicy policy = MakeFullPolicy(true, true);
    policy.killSwitchMode = AEGIS_KS_OFF;
    uint32_t count = 99;
    Expect(AegisWfpDryRunPolicy(&policy, nullptr, 0, &count) == AEGIS_WFP_OK, "DryRun Off failed");
    Expect(count == 0, "KillSwitch Off must plan 0 rules");

    policy.killSwitchMode = AEGIS_KS_CLOSE_DYNAMIC;
    count = 99;
    Expect(AegisWfpDryRunPolicy(&policy, nullptr, 0, &count) == AEGIS_WFP_OK, "DryRun CloseDynamic failed");
    Expect(count == 0, "KillSwitch CloseDynamic must plan 0 rules");
}

} // namespace

int main() {
    TestAbiAndBfeCheck();
    TestStrictWeightHierarchyAndZeroMaskOmission();
    TestIpv6PrefixHostBitMaskingWhenIpv6Allowed();
    TestKillSwitchOffProducesZeroRules();

    if (gFailures == 0) {
        std::printf("aegis_wfp_tests: ALL PASSED\n");
        return 0;
    }
    std::fprintf(stderr, "aegis_wfp_tests: %d FAILURE(S)\n", gFailures);
    return 1;
}
