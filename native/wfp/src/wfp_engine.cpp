#include "aegis_wfp.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <rpc.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <mutex>
#include <string>
#include <vector>

namespace {

// Deterministic AegisWarp-2 WFP GUIDs.
// Provider:  {A7E2B610-4D3E-4B19-9F6A-2A0E5C8B1001}
constexpr GUID kAegisProviderGuid = {
    0xa7e2b610, 0x4d3e, 0x4b19, {0x9f, 0x6a, 0x2a, 0x0e, 0x5c, 0x8b, 0x10, 0x01}
};

// Dynamic Sublayer (weight 1001): {A7E2B610-4D3E-4B19-9F6A-2A0E5C8B1002}
constexpr GUID kAegisSublayerDynamicGuid = {
    0xa7e2b610, 0x4d3e, 0x4b19, {0x9f, 0x6a, 0x2a, 0x0e, 0x5c, 0x8b, 0x10, 0x02}
};

// Permanent Sublayer (weight 1000): {A7E2B610-4D3E-4B19-9F6A-2A0E5C8B1003}
constexpr GUID kAegisSublayerPermanentGuid = {
    0xa7e2b610, 0x4d3e, 0x4b19, {0x9f, 0x6a, 0x2a, 0x0e, 0x5c, 0x8b, 0x10, 0x03}
};

// Split-Tunnel Sublayer (legacy/auxiliary cleanup): {A7E2B610-4D3E-4B19-9F6A-2A0E5C8B1004}
constexpr GUID kAegisSublayerSplitGuid = {
    0xa7e2b610, 0x4d3e, 0x4b19, {0x9f, 0x6a, 0x2a, 0x0e, 0x5c, 0x8b, 0x10, 0x04}
};

struct InternalRule {
    AegisWfpPlannedRule planned{};
    std::wstring        appPath;
};

struct EngineState {
    std::mutex   mutex;
    HANDLE       dynamicSession = nullptr;
    uint32_t     dynamicFilterCount = 0;
    uint32_t     permanentFilterCount = 0;
    int32_t      lastErrorCode = AEGIS_WFP_OK;
    DWORD        lastWin32Error = ERROR_SUCCESS;
    std::wstring lastErrorMessage;
};

EngineState& GetState() {
    static EngineState state;
    return state;
}

void RecordErrorLocked(EngineState& st, int32_t code, DWORD win32Err, const std::wstring& msg) {
    st.lastErrorCode = code;
    st.lastWin32Error = win32Err;
    st.lastErrorMessage = msg;
}

void ClearErrorLocked(EngineState& st) {
    st.lastErrorCode = AEGIS_WFP_OK;
    st.lastWin32Error = ERROR_SUCCESS;
    st.lastErrorMessage.clear();
}

int32_t MapWin32Error(DWORD err, int32_t fallback) {
    if (err == ERROR_ACCESS_DENIED || err == static_cast<DWORD>(E_ACCESSDENIED)) {
        return AEGIS_WFP_ERR_ACCESS_DENIED;
    }
    return fallback;
}

std::wstring FormatWin32Error(const wchar_t* prefix, DWORD err) {
    wchar_t buf[256] = {};
    swprintf_s(buf, L"%s (Win32/WFP 0x%08lX)", prefix, static_cast<unsigned long>(err));
    return std::wstring(buf);
}

// Mask IPv4 bytes (network order in buf[0..3]) according to prefixLen (1..32).
void MaskIpv4Bytes(uint8_t buf[16], uint8_t prefixLen) {
    uint32_t host = (static_cast<uint32_t>(buf[0]) << 24) |
                    (static_cast<uint32_t>(buf[1]) << 16) |
                    (static_cast<uint32_t>(buf[2]) << 8) |
                    static_cast<uint32_t>(buf[3]);
    uint32_t mask = (prefixLen >= 32) ? 0xFFFFFFFFu : (prefixLen == 0 ? 0u : (~0u << (32u - prefixLen)));
    host &= mask;
    std::memset(buf, 0, 16);
    buf[0] = static_cast<uint8_t>((host >> 24) & 0xFFu);
    buf[1] = static_cast<uint8_t>((host >> 16) & 0xFFu);
    buf[2] = static_cast<uint8_t>((host >> 8) & 0xFFu);
    buf[3] = static_cast<uint8_t>(host & 0xFFu);
}

// Deterministically zero all host bits beyond prefixLen (1..128) in a 16-byte IPv6 address.
void MaskIpv6Bytes(uint8_t buf[16], uint8_t prefixLen) {
    if (prefixLen >= 128) {
        return;
    }
    if (prefixLen == 0) {
        std::memset(buf, 0, 16);
        return;
    }
    const size_t fullBytes = prefixLen / 8u;
    const unsigned remBits = prefixLen % 8u;
    if (remBits > 0 && fullBytes < 16) {
        const uint8_t keepMask = static_cast<uint8_t>(0xFFu << (8u - remBits));
        buf[fullBytes] &= keepMask;
        for (size_t i = fullBytes + 1; i < 16; ++i) {
            buf[i] = 0;
        }
    } else {
        for (size_t i = fullBytes; i < 16; ++i) {
            buf[i] = 0;
        }
    }
}

uint32_t BytesToIpv4HostOrder(const uint8_t buf[16]) {
    return (static_cast<uint32_t>(buf[0]) << 24) |
           (static_cast<uint32_t>(buf[1]) << 16) |
           (static_cast<uint32_t>(buf[2]) << 8) |
           static_cast<uint32_t>(buf[3]);
}

uint32_t PrefixToIpv4MaskHostOrder(uint8_t prefixLen) {
    if (prefixLen == 0) {
        return 0u;
    }
    if (prefixLen >= 32) {
        return 0xFFFFFFFFu;
    }
    return ~0u << (32u - prefixLen);
}

void SetRuleName(AegisWfpPlannedRule& r, const char* name) {
    std::memset(r.ruleName, 0, sizeof(r.ruleName));
    if (name) {
        strncpy_s(r.ruleName, sizeof(r.ruleName), name, _TRUNCATE);
    }
}

InternalRule MakeBaseRule(uint32_t layerId, uint32_t action, uint8_t weight, const char* name) {
    InternalRule r{};
    r.planned.layerId = layerId;
    r.planned.action = action;
    r.planned.weight = weight;
    r.planned.addressFamily = (layerId == AEGIS_LAYER_ALE_AUTH_CONNECT_V4 ||
                               layerId == AEGIS_LAYER_ALE_AUTH_RECV_ACCEPT_V4)
                                  ? AEGIS_AF_IPV4
                                  : AEGIS_AF_IPV6;
    SetRuleName(r.planned, name);
    return r;
}

void SetRemoteIpv4(InternalRule& r, uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint8_t prefixLen) {
    if (prefixLen == 0) {
        // Safe /0 invariant: omit FWPM_CONDITION_IP_REMOTE_ADDRESS completely.
        r.planned.hasRemoteAddress = 0;
        r.planned.remotePrefixLen = 0;
        std::memset(r.planned.remoteAddress, 0, 16);
        return;
    }
    r.planned.hasRemoteAddress = 1;
    r.planned.addressFamily = AEGIS_AF_IPV4;
    r.planned.remotePrefixLen = (prefixLen > 32) ? 32 : prefixLen;
    std::memset(r.planned.remoteAddress, 0, 16);
    r.planned.remoteAddress[0] = a;
    r.planned.remoteAddress[1] = b;
    r.planned.remoteAddress[2] = c;
    r.planned.remoteAddress[3] = d;
    MaskIpv4Bytes(r.planned.remoteAddress, r.planned.remotePrefixLen);
}

void SetRemoteIpv6(InternalRule& r, const uint8_t addr[16], uint8_t prefixLen) {
    if (prefixLen == 0) {
        // Safe /0 invariant: omit FWPM_CONDITION_IP_REMOTE_ADDRESS completely.
        r.planned.hasRemoteAddress = 0;
        r.planned.remotePrefixLen = 0;
        std::memset(r.planned.remoteAddress, 0, 16);
        return;
    }
    r.planned.hasRemoteAddress = 1;
    r.planned.addressFamily = AEGIS_AF_IPV6;
    r.planned.remotePrefixLen = (prefixLen > 128) ? 128 : prefixLen;
    std::memcpy(r.planned.remoteAddress, addr, 16);
    MaskIpv6Bytes(r.planned.remoteAddress, r.planned.remotePrefixLen);
}

// Single authoritative rule planner shared by both AegisWfpDryRunPolicy and AegisWfpApplyPolicy.
int32_t BuildPlannedRules(const AegisWfpPolicy& policy, std::vector<InternalRule>& outRules) {
    outRules.clear();

    if (policy.killSwitchMode == AEGIS_KS_OFF || policy.killSwitchMode == AEGIS_KS_CLOSE_DYNAMIC) {
        return AEGIS_WFP_OK;
    }
    if (policy.killSwitchMode != AEGIS_KS_DYNAMIC && policy.killSwitchMode != AEGIS_KS_PERMANENT) {
        return AEGIS_WFP_ERR_INVALID_ARG;
    }

    const bool allowLan = (policy.allowLan != 0);
    const bool blockIpv6 = (policy.blockIpv6Leaks != 0);
    const bool blockOutsideDns = (policy.blockOutsideDns != 0);

    // -------------------------------------------------------------------------
    // Weight 16: Permit aegiswarp-core.exe daemon process on V4 & V6 connect
    // -------------------------------------------------------------------------
    if (policy.daemonAppPath != nullptr && policy.daemonAppPath[0] != L'\0') {
        auto r4 = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V4, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_DAEMON_APP, "PermitDaemonAppV4");
        r4.planned.hasAppId = 1;
        r4.appPath = policy.daemonAppPath;
        outRules.push_back(std::move(r4));

        auto r6 = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V6, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_DAEMON_APP, "PermitDaemonAppV6");
        r6.planned.hasAppId = 1;
        r6.appPath = policy.daemonAppPath;
        outRules.push_back(std::move(r6));
    }

    // -------------------------------------------------------------------------
    // Weight 15: Loopback (V4 + V6 connect + V6 recv_accept), DHCP (67/68, 546/547),
    //            and active Wintun interface LUID
    // -------------------------------------------------------------------------
    {
        auto lb4 = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V4, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_CORE_ALLOW, "PermitLoopbackV4");
        SetRemoteIpv4(lb4, 127, 0, 0, 0, 8);
        outRules.push_back(std::move(lb4));

        constexpr uint8_t kLoopbackV6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        auto lb6Out = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V6, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_CORE_ALLOW, "PermitLoopbackV6Out");
        SetRemoteIpv6(lb6Out, kLoopbackV6, 128);
        outRules.push_back(std::move(lb6Out));

        auto lb6In = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_RECV_ACCEPT_V6, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_CORE_ALLOW, "PermitLoopbackV6In");
        SetRemoteIpv6(lb6In, kLoopbackV6, 128);
        outRules.push_back(std::move(lb6In));

        // DHCPv4: UDP client 68 -> server 67
        auto dhcp4 = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V4, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_CORE_ALLOW, "PermitDhcpV4");
        dhcp4.planned.protocol = AEGIS_PROTO_UDP;
        dhcp4.planned.localPort = 68;
        dhcp4.planned.remotePort = 67;
        outRules.push_back(std::move(dhcp4));

        // DHCPv6: UDP client 546 -> server 547
        auto dhcp6 = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V6, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_CORE_ALLOW, "PermitDhcpV6");
        dhcp6.planned.protocol = AEGIS_PROTO_UDP;
        dhcp6.planned.localPort = 546;
        dhcp6.planned.remotePort = 547;
        outRules.push_back(std::move(dhcp6));

        // Active Wintun interface LUID permit
        if (policy.tunInterfaceLuid != 0) {
            auto tun4 = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V4, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_CORE_ALLOW, "PermitWintunLuidV4");
            tun4.planned.hasLocalInterface = 1;
            tun4.planned.localInterfaceLuid = policy.tunInterfaceLuid;
            outRules.push_back(std::move(tun4));

            auto tun6 = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V6, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_CORE_ALLOW, "PermitWintunLuidV6");
            tun6.planned.hasLocalInterface = 1;
            tun6.planned.localInterfaceLuid = policy.tunInterfaceLuid;
            outRules.push_back(std::move(tun6));
        }
    }

    // -------------------------------------------------------------------------
    // Weight 14: Split-Exclude apps (LAN permits are emitted at Weight 6 below Weight 8
    //            BlockOutsideDns so allowLan=1 cannot bypass port-53 DNS leak blocking!)
    // -------------------------------------------------------------------------
    if (policy.splitTunnelMode == AEGIS_SPLIT_EXCLUDE && policy.splitAppPaths != nullptr) {
        for (uint32_t i = 0; i < policy.splitAppPathCount; ++i) {
            const wchar_t* path = policy.splitAppPaths[i];
            if (path == nullptr || path[0] == L'\0') {
                continue;
            }
            auto ex4 = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V4, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_LAN_AND_SPLIT, "PermitSplitExcludeV4");
            ex4.planned.hasAppId = 1;
            ex4.appPath = path;
            outRules.push_back(std::move(ex4));

            if (!blockIpv6) {
                auto ex6 = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V6, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_LAN_AND_SPLIT, "PermitSplitExcludeV6");
                ex6.planned.hasAppId = 1;
                ex6.appPath = path;
                outRules.push_back(std::move(ex6));
            }
        }
    }

    // -------------------------------------------------------------------------
    // Weight 13: Active tunnel endpoint IP / port / protocol permit
    // -------------------------------------------------------------------------
    if (policy.tunnelEndpoints != nullptr) {
        for (uint32_t i = 0; i < policy.tunnelEndpointCount; ++i) {
            const AegisWfpEndpoint& ep = policy.tunnelEndpoints[i];
            if (ep.port == 0) {
                continue;
            }
            const uint8_t proto = (ep.protocol == AEGIS_PROTO_TCP) ? AEGIS_PROTO_TCP : AEGIS_PROTO_UDP;
            if (ep.addressFamily == AEGIS_AF_IPV4) {
                auto r = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V4, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_ENDPOINT, "PermitTunnelEndpointV4");
                SetRemoteIpv4(r, ep.address[0], ep.address[1], ep.address[2], ep.address[3], 32);
                r.planned.protocol = proto;
                r.planned.remotePort = ep.port;
                outRules.push_back(std::move(r));
            } else if (ep.addressFamily == AEGIS_AF_IPV6 && !blockIpv6) {
                auto r = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V6, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_ENDPOINT, "PermitTunnelEndpointV6");
                SetRemoteIpv6(r, ep.address, 128);
                r.planned.protocol = proto;
                r.planned.remotePort = ep.port;
                outRules.push_back(std::move(r));
            }
        }
    }

    // -------------------------------------------------------------------------
    // Weight 10: Narrow DNS Resolver Permits — STRICTLY TCP/53 and UDP/53 ONLY!
    //            ZERO IPv6 resolver permits when blockIpv6Leaks == true!
    // -------------------------------------------------------------------------
    if (policy.dnsResolvers != nullptr) {
        for (uint32_t i = 0; i < policy.dnsResolverCount; ++i) {
            const AegisWfpDnsResolver& res = policy.dnsResolvers[i];
            if (res.addressFamily == AEGIS_AF_IPV4) {
                const uint8_t plen = (res.prefixLength == 0 || res.prefixLength > 32) ? 32 : res.prefixLength;

                auto udp = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V4, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_DNS_RESOLVER, "PermitDnsResolverUdp53V4");
                SetRemoteIpv4(udp, res.address[0], res.address[1], res.address[2], res.address[3], plen);
                udp.planned.protocol = AEGIS_PROTO_UDP;
                udp.planned.remotePort = 53;
                outRules.push_back(std::move(udp));

                auto tcp = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V4, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_DNS_RESOLVER, "PermitDnsResolverTcp53V4");
                SetRemoteIpv4(tcp, res.address[0], res.address[1], res.address[2], res.address[3], plen);
                tcp.planned.protocol = AEGIS_PROTO_TCP;
                tcp.planned.remotePort = 53;
                outRules.push_back(std::move(tcp));
            } else if (res.addressFamily == AEGIS_AF_IPV6) {
                if (blockIpv6) {
                    // CRITICAL INVARIANT: Never emit IPv6 resolver permits when IPv6 leak
                    // protection is enabled, or Weight 10 would outrank Weight 2 IPv6 block.
                    continue;
                }
                const uint8_t plen = (res.prefixLength == 0 || res.prefixLength > 128) ? 128 : res.prefixLength;

                auto udp = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V6, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_DNS_RESOLVER, "PermitDnsResolverUdp53V6");
                SetRemoteIpv6(udp, res.address, plen);
                udp.planned.protocol = AEGIS_PROTO_UDP;
                udp.planned.remotePort = 53;
                outRules.push_back(std::move(udp));

                auto tcp = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V6, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_DNS_RESOLVER, "PermitDnsResolverTcp53V6");
                SetRemoteIpv6(tcp, res.address, plen);
                tcp.planned.protocol = AEGIS_PROTO_TCP;
                tcp.planned.remotePort = 53;
                outRules.push_back(std::move(tcp));
            }
        }
    }

    // -------------------------------------------------------------------------
    // Weight 8: Block outside DNS (remotePort == 53, TCP & UDP) — /0 omits remote IP!
    // -------------------------------------------------------------------------
    if (blockOutsideDns) {
        auto blkUdp4 = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V4, AEGIS_ACTION_BLOCK, AEGIS_WEIGHT_BLOCK_OUT_DNS, "BlockOutsideDnsUdp53V4");
        blkUdp4.planned.protocol = AEGIS_PROTO_UDP;
        blkUdp4.planned.remotePort = 53;
        outRules.push_back(std::move(blkUdp4));

        auto blkTcp4 = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V4, AEGIS_ACTION_BLOCK, AEGIS_WEIGHT_BLOCK_OUT_DNS, "BlockOutsideDnsTcp53V4");
        blkTcp4.planned.protocol = AEGIS_PROTO_TCP;
        blkTcp4.planned.remotePort = 53;
        outRules.push_back(std::move(blkTcp4));

        auto blkUdp6 = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V6, AEGIS_ACTION_BLOCK, AEGIS_WEIGHT_BLOCK_OUT_DNS, "BlockOutsideDnsUdp53V6");
        blkUdp6.planned.protocol = AEGIS_PROTO_UDP;
        blkUdp6.planned.remotePort = 53;
        outRules.push_back(std::move(blkUdp6));

        auto blkTcp6 = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V6, AEGIS_ACTION_BLOCK, AEGIS_WEIGHT_BLOCK_OUT_DNS, "BlockOutsideDnsTcp53V6");
        blkTcp6.planned.protocol = AEGIS_PROTO_TCP;
        blkTcp6.planned.remotePort = 53;
        outRules.push_back(std::move(blkTcp6));
    }

    // -------------------------------------------------------------------------
    // Weight 6: Optional LAN permit (RFC1918, APIPA, mDNS, link-local IPv6).
    //           Placed strictly BELOW Weight 8 BlockOutsideDns so allowLan=1 never
    //           permits plaintext port-53 DNS leaks to LAN resolvers, while explicit
    //           Weight 10 DNS resolver permits still allow a user-chosen LAN resolver.
    // -------------------------------------------------------------------------
    if (allowLan) {
        auto lan10 = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V4, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_LAN, "PermitLan10");
        SetRemoteIpv4(lan10, 10, 0, 0, 0, 8);
        outRules.push_back(std::move(lan10));

        auto lan172 = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V4, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_LAN, "PermitLan172");
        SetRemoteIpv4(lan172, 172, 16, 0, 0, 12);
        outRules.push_back(std::move(lan172));

        auto lan192 = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V4, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_LAN, "PermitLan192");
        SetRemoteIpv4(lan192, 192, 168, 0, 0, 16);
        outRules.push_back(std::move(lan192));

        auto apipa = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V4, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_LAN, "PermitApipa");
        SetRemoteIpv4(apipa, 169, 254, 0, 0, 16);
        outRules.push_back(std::move(apipa));

        auto mdns = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V4, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_LAN, "PermitMdnsV4");
        SetRemoteIpv4(mdns, 224, 0, 0, 251, 32);
        outRules.push_back(std::move(mdns));

        if (!blockIpv6) {
            constexpr uint8_t kLinkLocalV6[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
            auto ll6 = MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V6, AEGIS_ACTION_PERMIT, AEGIS_WEIGHT_LAN, "PermitLanLinkLocalV6");
            SetRemoteIpv6(ll6, kLinkLocalV6, 10);
            outRules.push_back(std::move(ll6));
        }
    }

    // -------------------------------------------------------------------------
    // Weight 2: Block all non-loopback IPv6 when blockIpv6Leaks == true
    // -------------------------------------------------------------------------
    if (blockIpv6) {
        outRules.push_back(MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V6, AEGIS_ACTION_BLOCK, AEGIS_WEIGHT_BLOCK_IPV6, "BlockIpv6LeakOut"));
        outRules.push_back(MakeBaseRule(AEGIS_LAYER_ALE_AUTH_RECV_ACCEPT_V6, AEGIS_ACTION_BLOCK, AEGIS_WEIGHT_BLOCK_IPV6, "BlockIpv6LeakIn"));
    }

    // -------------------------------------------------------------------------
    // Weight 1: Catch-all outbound connect block (/0 omits remote IP!)
    // -------------------------------------------------------------------------
    outRules.push_back(MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V4, AEGIS_ACTION_BLOCK, AEGIS_WEIGHT_BLOCK_ALL, "BlockAllOutboundV4"));
    outRules.push_back(MakeBaseRule(AEGIS_LAYER_ALE_AUTH_CONNECT_V6, AEGIS_ACTION_BLOCK, AEGIS_WEIGHT_BLOCK_ALL, "BlockAllOutboundV6"));

    return AEGIS_WFP_OK;
}

const GUID& LayerIdToGuid(uint32_t layerId) {
    switch (layerId) {
    case AEGIS_LAYER_ALE_AUTH_CONNECT_V4:     return FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    case AEGIS_LAYER_ALE_AUTH_CONNECT_V6:     return FWPM_LAYER_ALE_AUTH_CONNECT_V6;
    case AEGIS_LAYER_ALE_AUTH_RECV_ACCEPT_V4: return FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
    case AEGIS_LAYER_ALE_AUTH_RECV_ACCEPT_V6: return FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
    default:                                  return FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    }
}

bool IsAegisSublayer(const GUID& g) {
    return IsEqualGUID(g, kAegisSublayerDynamicGuid) ||
           IsEqualGUID(g, kAegisSublayerPermanentGuid) ||
           IsEqualGUID(g, kAegisSublayerSplitGuid);
}

// SAFE Filter Enumeration & Deletion:
// NEVER pass a zero-initialized FWPM_FILTER_ENUM_TEMPLATE0 with layerKey = GUID_NULL!
// Always call FwpmFilterCreateEnumHandle0(engine, nullptr, &enumHandle) and filter in user space.
DWORD PurgeFiltersInEngine(HANDLE engine, const GUID* targetSublayerOrNull, uint32_t* outDeletedCount) {
    if (outDeletedCount) {
        *outDeletedCount = 0;
    }

    HANDLE enumHandle = nullptr;
    DWORD status = FwpmFilterCreateEnumHandle0(engine, nullptr, &enumHandle);
    if (status != ERROR_SUCCESS) {
        return status;
    }

    std::vector<UINT64> idsToDelete;
    constexpr UINT32 kBatchSize = 256;

    for (;;) {
        FWPM_FILTER0** entries = nullptr;
        UINT32 numReturned = 0;
        status = FwpmFilterEnum0(engine, enumHandle, kBatchSize, &entries, &numReturned);
        if (status != ERROR_SUCCESS) {
            break;
        }
        if (numReturned == 0 || entries == nullptr) {
            if (entries != nullptr) {
                FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
            }
            break;
        }

        for (UINT32 i = 0; i < numReturned; ++i) {
            const FWPM_FILTER0* f = entries[i];
            if (f == nullptr) {
                continue;
            }
            const bool ownedByProvider = (f->providerKey != nullptr && IsEqualGUID(*f->providerKey, kAegisProviderGuid));
            const bool ownedBySublayer = IsAegisSublayer(f->subLayerKey);

            if (targetSublayerOrNull != nullptr) {
                if (IsEqualGUID(f->subLayerKey, *targetSublayerOrNull) && (ownedByProvider || ownedBySublayer)) {
                    idsToDelete.push_back(f->filterId);
                }
            } else {
                if (ownedByProvider || ownedBySublayer) {
                    idsToDelete.push_back(f->filterId);
                }
            }
        }

        FwpmFreeMemory0(reinterpret_cast<void**>(&entries));
        if (numReturned < kBatchSize) {
            break;
        }
    }

    FwpmFilterDestroyEnumHandle0(engine, enumHandle);
    if (status != ERROR_SUCCESS) {
        return status;
    }

    uint32_t deleted = 0;
    for (UINT64 filterId : idsToDelete) {
        DWORD delStatus = FwpmFilterDeleteById0(engine, filterId);
        if (delStatus == ERROR_SUCCESS) {
            ++deleted;
        } else if (delStatus != FWP_E_FILTER_NOT_FOUND) {
            return delStatus;
        }
    }
    if (outDeletedCount) {
        *outDeletedCount = deleted;
    }
    return ERROR_SUCCESS;
}

DWORD EnsureProviderAndSublayer(HANDLE engine, const GUID& sublayerGuid, UINT16 sublayerWeight, const wchar_t* sublayerName, bool persistent) {
    FWPM_PROVIDER0 provider{};
    provider.providerKey = kAegisProviderGuid;
    provider.displayData.name = const_cast<wchar_t*>(L"AegisWarp-2 Firewall Provider");
    provider.displayData.description = const_cast<wchar_t*>(L"AegisWarp-2 Kernel Kill Switch and Leak Protection");
    provider.flags = persistent ? FWPM_PROVIDER_FLAG_PERSISTENT : 0;

    DWORD status = FwpmProviderAdd0(engine, &provider, nullptr);
    if (status != ERROR_SUCCESS && status != FWP_E_ALREADY_EXISTS) {
        return status;
    }

    FWPM_SUBLAYER0 sublayer{};
    sublayer.subLayerKey = sublayerGuid;
    sublayer.displayData.name = const_cast<wchar_t*>(sublayerName);
    sublayer.displayData.description = const_cast<wchar_t*>(L"AegisWarp-2 Kill Switch Sublayer");
    sublayer.providerKey = const_cast<GUID*>(&kAegisProviderGuid);
    sublayer.weight = sublayerWeight;
    sublayer.flags = persistent ? FWPM_SUBLAYER_FLAG_PERSISTENT : 0;

    status = FwpmSubLayerAdd0(engine, &sublayer, nullptr);
    if (status != ERROR_SUCCESS && status != FWP_E_ALREADY_EXISTS) {
        return status;
    }
    return ERROR_SUCCESS;
}

DWORD AddSingleFilter(HANDLE engine, const GUID& sublayerGuid, bool persistent, const InternalRule& rule, bool* outSkipped) {
    if (outSkipped != nullptr) {
        *outSkipped = false;
    }
    FWPM_FILTER0 filter{};
    std::wstring wideName;
    wideName.reserve(64);
    for (const char* p = rule.planned.ruleName; *p != '\0'; ++p) {
        wideName.push_back(static_cast<wchar_t>(static_cast<unsigned char>(*p)));
    }
    if (wideName.empty()) {
        wideName = L"AegisWarp2Rule";
    }

    filter.displayData.name = wideName.data();
    filter.displayData.description = const_cast<wchar_t*>(L"AegisWarp-2 WFP Policy Rule");
    filter.providerKey = const_cast<GUID*>(&kAegisProviderGuid);
    filter.layerKey = LayerIdToGuid(rule.planned.layerId);
    filter.subLayerKey = sublayerGuid;
    filter.flags = persistent ? FWPM_FILTER_FLAG_PERSISTENT : 0;
    filter.action.type = (rule.planned.action == AEGIS_ACTION_PERMIT) ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;

    // IMPORTANT: Use FWP_UINT64 weight so weights 1..16 (including 16!) are always valid in BFE
    // (FWP_UINT8 only allows 0..15 in Windows WFP).
    UINT64 weightVal = static_cast<UINT64>(rule.planned.weight);
    filter.weight.type = FWP_UINT64;
    filter.weight.uint64 = &weightVal;

    std::vector<FWPM_FILTER_CONDITION0> conds;
    conds.reserve(6);

    FWP_V4_ADDR_AND_MASK v4Mask{};
    FWP_V6_ADDR_AND_MASK v6Mask{};
    UINT64 luidVal = rule.planned.localInterfaceLuid;
    FWP_BYTE_BLOB* appBlob = nullptr;

    if (rule.planned.hasAppId != 0) {
        DWORD appStatus = FwpmGetAppIdFromFileName0(rule.appPath.c_str(), &appBlob);
        if (appStatus != ERROR_SUCCESS || appBlob == nullptr) {
            // Gracefully skip stale/uninstalled split-exclude app paths instead of aborting
            // the entire kill-switch transaction. Weight 16 daemon AppID remains strict fail-closed.
            if (rule.planned.weight == AEGIS_WEIGHT_LAN_AND_SPLIT) {
                if (outSkipped != nullptr) {
                    *outSkipped = true;
                }
                return ERROR_SUCCESS;
            }
            return (appStatus != ERROR_SUCCESS) ? appStatus : ERROR_INVALID_PARAMETER;
        }
        FWPM_FILTER_CONDITION0 c{};
        c.fieldKey = FWPM_CONDITION_ALE_APP_ID;
        c.matchType = FWP_MATCH_EQUAL;
        c.conditionValue.type = FWP_BYTE_BLOB_TYPE;
        c.conditionValue.byteBlob = appBlob;
        conds.push_back(c);
    }

    if (rule.planned.hasLocalInterface != 0 && luidVal != 0) {
        FWPM_FILTER_CONDITION0 c{};
        c.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
        c.matchType = FWP_MATCH_EQUAL;
        c.conditionValue.type = FWP_UINT64;
        c.conditionValue.uint64 = &luidVal;
        conds.push_back(c);
    }

    // Safe /0 CIDR invariant: ONLY add FWPM_CONDITION_IP_REMOTE_ADDRESS when hasRemoteAddress != 0
    // and remotePrefixLen > 0.
    if (rule.planned.hasRemoteAddress != 0 && rule.planned.remotePrefixLen > 0) {
        if (rule.planned.addressFamily == AEGIS_AF_IPV4) {
            v4Mask.mask = PrefixToIpv4MaskHostOrder(rule.planned.remotePrefixLen);
            v4Mask.addr = BytesToIpv4HostOrder(rule.planned.remoteAddress) & v4Mask.mask;
            FWPM_FILTER_CONDITION0 c{};
            c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            c.matchType = FWP_MATCH_EQUAL;
            c.conditionValue.type = FWP_V4_ADDR_MASK;
            c.conditionValue.v4AddrMask = &v4Mask;
            conds.push_back(c);
        } else {
            std::memcpy(v6Mask.addr, rule.planned.remoteAddress, 16);
            v6Mask.prefixLength = rule.planned.remotePrefixLen;
            MaskIpv6Bytes(v6Mask.addr, v6Mask.prefixLength);
            FWPM_FILTER_CONDITION0 c{};
            c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            c.matchType = FWP_MATCH_EQUAL;
            c.conditionValue.type = FWP_V6_ADDR_MASK;
            c.conditionValue.v6AddrMask = &v6Mask;
            conds.push_back(c);
        }
    }

    if (rule.planned.protocol != AEGIS_PROTO_ANY) {
        FWPM_FILTER_CONDITION0 c{};
        c.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
        c.matchType = FWP_MATCH_EQUAL;
        c.conditionValue.type = FWP_UINT8;
        c.conditionValue.uint8 = rule.planned.protocol;
        conds.push_back(c);
    }

    if (rule.planned.remotePort != 0) {
        FWPM_FILTER_CONDITION0 c{};
        c.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
        c.matchType = FWP_MATCH_EQUAL;
        c.conditionValue.type = FWP_UINT16;
        c.conditionValue.uint16 = rule.planned.remotePort;
        conds.push_back(c);
    }

    if (rule.planned.localPort != 0) {
        FWPM_FILTER_CONDITION0 c{};
        c.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
        c.matchType = FWP_MATCH_EQUAL;
        c.conditionValue.type = FWP_UINT16;
        c.conditionValue.uint16 = rule.planned.localPort;
        conds.push_back(c);
    }

    filter.numFilterConditions = static_cast<UINT32>(conds.size());
    filter.filterCondition = conds.empty() ? nullptr : conds.data();

    UINT64 filterId = 0;
    DWORD status = FwpmFilterAdd0(engine, &filter, nullptr, &filterId);

    if (appBlob != nullptr) {
        FwpmFreeMemory0(reinterpret_cast<void**>(&appBlob));
    }
    return status;
}

int32_t RemovePermanentLocked(EngineState& st, uint32_t* outRemoved) {
    if (outRemoved) {
        *outRemoved = 0;
    }

    FWPM_SESSION0 session{};
    session.displayData.name = const_cast<wchar_t*>(L"AegisWarp-2 Cleanup Session");
    HANDLE engine = nullptr;
    DWORD status = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine);
    if (status != ERROR_SUCCESS) {
        RecordErrorLocked(st, MapWin32Error(status, AEGIS_WFP_ERR_ENGINE_OPEN), status,
                          FormatWin32Error(L"FwpmEngineOpen0 failed during permanent cleanup", status));
        return st.lastErrorCode;
    }

    status = FwpmTransactionBegin0(engine, 0);
    if (status != ERROR_SUCCESS) {
        FwpmEngineClose0(engine);
        RecordErrorLocked(st, MapWin32Error(status, AEGIS_WFP_ERR_TRANSACTION), status,
                          FormatWin32Error(L"FwpmTransactionBegin0 failed", status));
        return st.lastErrorCode;
    }

    uint32_t deleted = 0;
    status = PurgeFiltersInEngine(engine, &kAegisSublayerPermanentGuid, &deleted);
    if (status == ERROR_SUCCESS) {
        DWORD delSub = FwpmSubLayerDeleteByKey0(engine, &kAegisSublayerPermanentGuid);
        if (delSub != ERROR_SUCCESS && delSub != FWP_E_SUBLAYER_NOT_FOUND && delSub != FWP_E_IN_USE) {
            status = delSub;
        }
    }

    if (status == ERROR_SUCCESS) {
        status = FwpmTransactionCommit0(engine);
    } else {
        FwpmTransactionAbort0(engine);
    }

    FwpmEngineClose0(engine);

    if (status != ERROR_SUCCESS) {
        RecordErrorLocked(st, MapWin32Error(status, AEGIS_WFP_ERR_FILTER_ENUM), status,
                          FormatWin32Error(L"Permanent filter removal failed", status));
        return st.lastErrorCode;
    }

    st.permanentFilterCount = 0;
    if (outRemoved) {
        *outRemoved = deleted;
    }
    return AEGIS_WFP_OK;
}

int32_t QueryBfeState(uint32_t* outServiceState) {
    if (outServiceState) {
        *outServiceState = 0;
    }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm == nullptr) {
        DWORD err = GetLastError();
        return MapWin32Error(err, AEGIS_WFP_ERR_BFE_NOT_RUNNING);
    }

    SC_HANDLE svc = OpenServiceW(scm, L"BFE", SERVICE_QUERY_STATUS);
    if (svc == nullptr) {
        DWORD err = GetLastError();
        CloseServiceHandle(scm);
        return MapWin32Error(err, AEGIS_WFP_ERR_BFE_NOT_RUNNING);
    }

    SERVICE_STATUS_PROCESS ssp{};
    DWORD bytesNeeded = 0;
    BOOL ok = QueryServiceStatusEx(
        svc,
        SC_STATUS_PROCESS_INFO,
        reinterpret_cast<LPBYTE>(&ssp),
        sizeof(ssp),
        &bytesNeeded);
    DWORD err = ok ? ERROR_SUCCESS : GetLastError();

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);

    if (!ok) {
        return MapWin32Error(err, AEGIS_WFP_ERR_BFE_NOT_RUNNING);
    }

    if (outServiceState) {
        *outServiceState = ssp.dwCurrentState;
    }
    return (ssp.dwCurrentState == SERVICE_RUNNING) ? AEGIS_WFP_OK : AEGIS_WFP_ERR_BFE_NOT_RUNNING;
}

} // namespace

extern "C" {

AEGIS_WFP_API uint32_t AEGIS_WFP_CALL AegisWfpGetAbiVersion(void) {
    return AEGIS_WFP_ABI_VERSION;
}

AEGIS_WFP_API int32_t AEGIS_WFP_CALL AegisWfpCheckBfeRunning(uint32_t* outServiceState) {
    uint32_t state = 0;
    int32_t rc = QueryBfeState(&state);
    if (outServiceState != nullptr) {
        *outServiceState = state;
    }
    if (rc != AEGIS_WFP_OK) {
        auto& st = GetState();
        std::lock_guard<std::mutex> lock(st.mutex);
        RecordErrorLocked(st, rc, ERROR_SERVICE_NOT_ACTIVE,
                          L"Windows Base Filtering Engine (BFE) service is not running");
    }
    return rc;
}

AEGIS_WFP_API int32_t AEGIS_WFP_CALL AegisWfpDryRunPolicy(
    const AegisWfpPolicy* policy,
    AegisWfpPlannedRule*  outRules,
    uint32_t              maxRules,
    uint32_t*             outRuleCount) {
    if (policy == nullptr || outRuleCount == nullptr) {
        return AEGIS_WFP_ERR_INVALID_ARG;
    }
    if (policy->structSize != sizeof(AegisWfpPolicy)) {
        return AEGIS_WFP_ERR_INVALID_ARG;
    }

    std::vector<InternalRule> rules;
    int32_t rc = BuildPlannedRules(*policy, rules);
    if (rc != AEGIS_WFP_OK) {
        return rc;
    }

    *outRuleCount = static_cast<uint32_t>(rules.size());
    if (outRules == nullptr) {
        return AEGIS_WFP_OK;
    }
    if (maxRules < rules.size()) {
        return AEGIS_WFP_ERR_BUFFER_TOO_SMALL;
    }

    for (size_t i = 0; i < rules.size(); ++i) {
        outRules[i] = rules[i].planned;
    }
    return AEGIS_WFP_OK;
}

AEGIS_WFP_API int32_t AEGIS_WFP_CALL AegisWfpApplyPolicy(const AegisWfpPolicy* policy, AegisWfpApplyResult* outResult) {
    if (outResult != nullptr) {
        std::memset(outResult, 0, sizeof(*outResult));
    }
    if (policy == nullptr || policy->structSize != sizeof(AegisWfpPolicy)) {
        return AEGIS_WFP_ERR_INVALID_ARG;
    }

    auto& st = GetState();
    std::lock_guard<std::mutex> lock(st.mutex);

    // 1. Mandatory BFE Pre-Check (fail-closed if BFE is not running).
    uint32_t bfeState = 0;
    int32_t bfeRc = QueryBfeState(&bfeState);
    if (bfeRc != AEGIS_WFP_OK) {
        RecordErrorLocked(st, bfeRc, ERROR_SERVICE_NOT_ACTIVE,
                          L"Cannot apply WFP policy: Base Filtering Engine (BFE) is not running");
        if (outResult) {
            outResult->win32Error = ERROR_SERVICE_NOT_ACTIVE;
        }
        return bfeRc;
    }

    // 2. Plan rules using the exact shared planner.
    std::vector<InternalRule> rules;
    int32_t planRc = BuildPlannedRules(*policy, rules);
    if (planRc != AEGIS_WFP_OK) {
        RecordErrorLocked(st, planRc, ERROR_INVALID_PARAMETER, L"Invalid WFP policy parameters");
        return planRc;
    }

    // 3a. If CloseDynamic -> drop ONLY dynamic session filters while preserving any armed Permanent Kill Switch.
    if (policy->killSwitchMode == AEGIS_KS_CLOSE_DYNAMIC) {
        uint32_t removedDyn = st.dynamicFilterCount;
        if (st.dynamicSession != nullptr) {
            FwpmEngineClose0(st.dynamicSession);
            st.dynamicSession = nullptr;
            st.dynamicFilterCount = 0;
        }
        ClearErrorLocked(st);
        if (outResult) {
            outResult->removedRuleCount = removedDyn;
            outResult->isPermanent = (st.permanentFilterCount > 0) ? 1u : 0u;
        }
        return AEGIS_WFP_OK;
    }

    // 3b. If Off -> remove dynamic session AND permanent filters cleanly.
    if (policy->killSwitchMode == AEGIS_KS_OFF) {
        if (st.dynamicSession != nullptr) {
            FwpmEngineClose0(st.dynamicSession);
            st.dynamicSession = nullptr;
            st.dynamicFilterCount = 0;
        }
        uint32_t removedPerm = 0;
        int32_t permRc = RemovePermanentLocked(st, &removedPerm);
        if (permRc != AEGIS_WFP_OK) {
            if (outResult) {
                outResult->win32Error = st.lastWin32Error;
            }
            return permRc;
        }
        ClearErrorLocked(st);
        if (outResult) {
            outResult->removedRuleCount = removedPerm;
        }
        return AEGIS_WFP_OK;
    }

    const bool isPermanent = (policy->killSwitchMode == AEGIS_KS_PERMANENT);
    uint32_t totalRemoved = 0;

    // 4. Open target WFP engine session FIRST and commit the new sublayer BEFORE removing
    //    the old mode's filters/session so Dynamic <-> Permanent transitions never open a
    //    fail-open window if engine open, app-ID lookup, or transaction commit fails.
    HANDLE engine = nullptr;
    bool ownsNewHandle = false;

    if (!isPermanent && st.dynamicSession != nullptr) {
        engine = st.dynamicSession;
    } else {
        FWPM_SESSION0 session{};
        session.flags = isPermanent ? 0 : FWPM_SESSION_FLAG_DYNAMIC;
        session.displayData.name = const_cast<wchar_t*>(
            isPermanent ? L"AegisWarp-2 Permanent Kill Switch" : L"AegisWarp-2 Dynamic Kill Switch");
        session.displayData.description = const_cast<wchar_t*>(L"AegisWarp-2 WFP Session");

        DWORD status = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine);
        if (status != ERROR_SUCCESS) {
            RecordErrorLocked(st, MapWin32Error(status, AEGIS_WFP_ERR_ENGINE_OPEN), status,
                              FormatWin32Error(L"FwpmEngineOpen0 failed", status));
            if (outResult) {
                outResult->win32Error = status;
            }
            return st.lastErrorCode;
        }
        ownsNewHandle = true;
    }

    const GUID& sublayerGuid = isPermanent ? kAegisSublayerPermanentGuid : kAegisSublayerDynamicGuid;
    const UINT16 sublayerWeight = isPermanent
        ? static_cast<UINT16>(AEGIS_SUBLAYER_WEIGHT_PERMANENT)
        : static_cast<UINT16>(AEGIS_SUBLAYER_WEIGHT_DYNAMIC);
    const wchar_t* sublayerName = isPermanent
        ? L"AegisWarp-2 Permanent Sublayer"
        : L"AegisWarp-2 Dynamic Sublayer";

    // 6. Execute atomic WFP transaction: register provider/sublayer, purge stale filters, insert rules.
    DWORD status = FwpmTransactionBegin0(engine, 0);
    if (status != ERROR_SUCCESS) {
        if (ownsNewHandle) {
            FwpmEngineClose0(engine);
        }
        RecordErrorLocked(st, MapWin32Error(status, AEGIS_WFP_ERR_TRANSACTION), status,
                          FormatWin32Error(L"FwpmTransactionBegin0 failed", status));
        if (outResult) {
            outResult->win32Error = status;
        }
        return st.lastErrorCode;
    }

    int32_t errCode = AEGIS_WFP_OK;
    status = EnsureProviderAndSublayer(engine, sublayerGuid, sublayerWeight, sublayerName, isPermanent);
    if (status != ERROR_SUCCESS) {
        errCode = MapWin32Error(status, AEGIS_WFP_ERR_SUBLAYER);
    }

    uint32_t purged = 0;
    if (status == ERROR_SUCCESS) {
        status = PurgeFiltersInEngine(engine, &sublayerGuid, &purged);
        if (status != ERROR_SUCCESS) {
            errCode = MapWin32Error(status, AEGIS_WFP_ERR_FILTER_ENUM);
        }
        totalRemoved += purged;
    }

    uint32_t added = 0;
    if (status == ERROR_SUCCESS) {
        for (const auto& rule : rules) {
            bool skipped = false;
            status = AddSingleFilter(engine, sublayerGuid, isPermanent, rule, &skipped);
            if (status != ERROR_SUCCESS) {
                errCode = MapWin32Error(status, AEGIS_WFP_ERR_FILTER_ADD);
                break;
            }
            if (!skipped) {
                ++added;
            }
        }
    }

    if (status == ERROR_SUCCESS) {
        status = FwpmTransactionCommit0(engine);
        if (status != ERROR_SUCCESS) {
            errCode = MapWin32Error(status, AEGIS_WFP_ERR_TRANSACTION);
        }
    } else {
        FwpmTransactionAbort0(engine);
    }

    if (status != ERROR_SUCCESS) {
        if (ownsNewHandle) {
            FwpmEngineClose0(engine);
        }
        RecordErrorLocked(st, errCode, status, FormatWin32Error(L"Failed to apply WFP policy", status));
        if (outResult) {
            outResult->win32Error = status;
        }
        return errCode;
    }

    // 6. Commit succeeded: now safely retire the previous mode's sublayer/session with zero gap.
    if (isPermanent) {
        FwpmEngineClose0(engine);
        st.permanentFilterCount = added;
        if (st.dynamicSession != nullptr) {
            totalRemoved += st.dynamicFilterCount;
            FwpmEngineClose0(st.dynamicSession);
            st.dynamicSession = nullptr;
            st.dynamicFilterCount = 0;
        }
    } else {
        st.dynamicSession = engine;
        st.dynamicFilterCount = added;
        uint32_t removedPerm = 0;
        int32_t permRc = RemovePermanentLocked(st, &removedPerm);
        if (permRc != AEGIS_WFP_OK) {
            if (outResult) {
                outResult->appliedRuleCount = added;
                outResult->removedRuleCount = totalRemoved;
                outResult->sublayerWeight = sublayerWeight;
                outResult->win32Error = st.lastWin32Error;
                outResult->isPermanent = 0u;
            }
            return permRc;
        }
        totalRemoved += removedPerm;
    }

    ClearErrorLocked(st);
    if (outResult != nullptr) {
        outResult->appliedRuleCount = added;
        outResult->removedRuleCount = totalRemoved;
        outResult->sublayerWeight = sublayerWeight;
        outResult->win32Error = ERROR_SUCCESS;
        outResult->isPermanent = isPermanent ? 1u : 0u;
    }
    return AEGIS_WFP_OK;
}

AEGIS_WFP_API int32_t AEGIS_WFP_CALL AegisWfpRemovePermanentFilters(void) {
    auto& st = GetState();
    std::lock_guard<std::mutex> lock(st.mutex);

    uint32_t bfeState = 0;
    int32_t bfeRc = QueryBfeState(&bfeState);
    if (bfeRc != AEGIS_WFP_OK) {
        RecordErrorLocked(st, bfeRc, ERROR_SERVICE_NOT_ACTIVE, L"BFE service is not running");
        return bfeRc;
    }
    uint32_t removed = 0;
    int32_t rc = RemovePermanentLocked(st, &removed);
    if (rc == AEGIS_WFP_OK) {
        ClearErrorLocked(st);
    }
    return rc;
}

AEGIS_WFP_API int32_t AEGIS_WFP_CALL AegisWfpRemoveAllObjects(void) {
    auto& st = GetState();
    std::lock_guard<std::mutex> lock(st.mutex);

    // Always close active dynamic session first so kernel drops dynamic objects immediately.
    if (st.dynamicSession != nullptr) {
        FwpmEngineClose0(st.dynamicSession);
        st.dynamicSession = nullptr;
        st.dynamicFilterCount = 0;
    }

    uint32_t bfeState = 0;
    int32_t bfeRc = QueryBfeState(&bfeState);
    if (bfeRc != AEGIS_WFP_OK) {
        RecordErrorLocked(st, bfeRc, ERROR_SERVICE_NOT_ACTIVE, L"BFE service is not running");
        return bfeRc;
    }

    FWPM_SESSION0 session{};
    session.displayData.name = const_cast<wchar_t*>(L"AegisWarp-2 Full Cleanup");
    HANDLE engine = nullptr;
    DWORD status = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine);
    if (status != ERROR_SUCCESS) {
        RecordErrorLocked(st, MapWin32Error(status, AEGIS_WFP_ERR_ENGINE_OPEN), status,
                          FormatWin32Error(L"FwpmEngineOpen0 failed during full cleanup", status));
        return st.lastErrorCode;
    }

    status = FwpmTransactionBegin0(engine, 0);
    if (status != ERROR_SUCCESS) {
        FwpmEngineClose0(engine);
        RecordErrorLocked(st, MapWin32Error(status, AEGIS_WFP_ERR_TRANSACTION), status,
                          FormatWin32Error(L"FwpmTransactionBegin0 failed during full cleanup", status));
        return st.lastErrorCode;
    }

    uint32_t deleted = 0;
    status = PurgeFiltersInEngine(engine, nullptr, &deleted);

    auto deleteSublayerSafe = [&](const GUID& g) {
        if (status != ERROR_SUCCESS) {
            return;
        }
        DWORD r = FwpmSubLayerDeleteByKey0(engine, &g);
        if (r != ERROR_SUCCESS && r != FWP_E_SUBLAYER_NOT_FOUND) {
            status = r;
        }
    };

    deleteSublayerSafe(kAegisSublayerDynamicGuid);
    deleteSublayerSafe(kAegisSublayerPermanentGuid);
    deleteSublayerSafe(kAegisSublayerSplitGuid);

    if (status == ERROR_SUCCESS) {
        DWORD r = FwpmProviderDeleteByKey0(engine, &kAegisProviderGuid);
        if (r != ERROR_SUCCESS && r != FWP_E_PROVIDER_NOT_FOUND) {
            status = r;
        }
    }

    if (status == ERROR_SUCCESS) {
        status = FwpmTransactionCommit0(engine);
    } else {
        FwpmTransactionAbort0(engine);
    }

    FwpmEngineClose0(engine);

    if (status != ERROR_SUCCESS) {
        RecordErrorLocked(st, MapWin32Error(status, AEGIS_WFP_ERR_FILTER_ENUM), status,
                          FormatWin32Error(L"AegisWfpRemoveAllObjects failed", status));
        return st.lastErrorCode;
    }

    st.dynamicFilterCount = 0;
    st.permanentFilterCount = 0;
    ClearErrorLocked(st);
    return AEGIS_WFP_OK;
}

AEGIS_WFP_API int32_t AEGIS_WFP_CALL AegisWfpGetStatus(AegisWfpStatus* outStatus) {
    if (outStatus == nullptr) {
        return AEGIS_WFP_ERR_INVALID_ARG;
    }
    std::memset(outStatus, 0, sizeof(*outStatus));

    uint32_t bfeState = 0;
    QueryBfeState(&bfeState);

    auto& st = GetState();
    std::lock_guard<std::mutex> lock(st.mutex);
    outStatus->bfeServiceState = bfeState;
    outStatus->dynamicSessionActive = (st.dynamicSession != nullptr) ? 1u : 0u;
    outStatus->dynamicFilterCount = st.dynamicFilterCount;
    outStatus->permanentFilterCount = st.permanentFilterCount;
    outStatus->lastErrorCode = st.lastErrorCode;
    outStatus->lastWin32Error = st.lastWin32Error;
    return AEGIS_WFP_OK;
}

AEGIS_WFP_API uint32_t AEGIS_WFP_CALL AegisWfpGetLastErrorMessage(wchar_t* buffer, uint32_t bufferChars) {
    auto& st = GetState();
    std::lock_guard<std::mutex> lock(st.mutex);

    const uint32_t required = static_cast<uint32_t>(st.lastErrorMessage.size() + 1);
    if (buffer == nullptr || bufferChars == 0) {
        return required;
    }
    const size_t copyCount = std::min<size_t>(st.lastErrorMessage.size(), static_cast<size_t>(bufferChars - 1));
    if (copyCount > 0) {
        std::wmemcpy(buffer, st.lastErrorMessage.data(), copyCount);
    }
    buffer[copyCount] = L'\0';
    return static_cast<uint32_t>(copyCount);
}

} // extern "C"
