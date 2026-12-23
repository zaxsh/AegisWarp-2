#pragma once

#include <stdint.h>
#include <wchar.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
#  if defined(AEGIS_WFP_EXPORTS)
#    define AEGIS_WFP_API __declspec(dllexport)
#  else
#    define AEGIS_WFP_API __declspec(dllimport)
#  endif
#  define AEGIS_WFP_CALL __cdecl
#else
#  define AEGIS_WFP_API
#  define AEGIS_WFP_CALL
#endif

// ABI version bumped on any struct layout change.
#define AEGIS_WFP_ABI_VERSION 2u

// Return codes (0 = success, negative = structured error).
#define AEGIS_WFP_OK                       0
#define AEGIS_WFP_ERR_INVALID_ARG         -1
#define AEGIS_WFP_ERR_BFE_NOT_RUNNING     -2
#define AEGIS_WFP_ERR_ACCESS_DENIED       -3
#define AEGIS_WFP_ERR_ENGINE_OPEN         -4
#define AEGIS_WFP_ERR_TRANSACTION         -5
#define AEGIS_WFP_ERR_PROVIDER            -6
#define AEGIS_WFP_ERR_SUBLAYER            -7
#define AEGIS_WFP_ERR_FILTER_ADD          -8
#define AEGIS_WFP_ERR_FILTER_ENUM         -9
#define AEGIS_WFP_ERR_APP_ID              -10
#define AEGIS_WFP_ERR_BUFFER_TOO_SMALL    -11
#define AEGIS_WFP_ERR_INTERNAL            -12

// Kill switch modes.
#define AEGIS_KS_OFF           0u
#define AEGIS_KS_DYNAMIC       1u
#define AEGIS_KS_PERMANENT     2u
#define AEGIS_KS_CLOSE_DYNAMIC 3u // Closes dynamic session only; preserves permanent kill-switch filters.

// Split tunnel modes.
#define AEGIS_SPLIT_DISABLED 0u
#define AEGIS_SPLIT_EXCLUDE  1u
#define AEGIS_SPLIT_INCLUDE  2u

// Address families (compact ABI constants).
#define AEGIS_AF_IPV4 4u
#define AEGIS_AF_IPV6 6u

// IP protocol numbers.
#define AEGIS_PROTO_ANY 0u
#define AEGIS_PROTO_TCP 6u
#define AEGIS_PROTO_UDP 17u

// Planned rule layer IDs (used in DryRun inspection and kernel application).
#define AEGIS_LAYER_ALE_AUTH_CONNECT_V4     1u
#define AEGIS_LAYER_ALE_AUTH_CONNECT_V6     2u
#define AEGIS_LAYER_ALE_AUTH_RECV_ACCEPT_V4 3u
#define AEGIS_LAYER_ALE_AUTH_RECV_ACCEPT_V6 4u

// Planned rule actions.
#define AEGIS_ACTION_BLOCK  0u
#define AEGIS_ACTION_PERMIT 1u

// Rule weight hierarchy constants.
#define AEGIS_WEIGHT_DAEMON_APP    16u
#define AEGIS_WEIGHT_CORE_ALLOW    15u
#define AEGIS_WEIGHT_LAN_AND_SPLIT 14u
#define AEGIS_WEIGHT_ENDPOINT      13u
#define AEGIS_WEIGHT_DNS_RESOLVER  10u
#define AEGIS_WEIGHT_BLOCK_OUT_DNS  8u
#define AEGIS_WEIGHT_LAN            6u
#define AEGIS_WEIGHT_BLOCK_IPV6     2u
#define AEGIS_WEIGHT_BLOCK_ALL      1u

// Sublayer weights.
#define AEGIS_SUBLAYER_WEIGHT_DYNAMIC   1001u
#define AEGIS_SUBLAYER_WEIGHT_PERMANENT 1000u

typedef struct AegisWfpEndpoint {
    uint32_t addressFamily; // AEGIS_AF_IPV4 or AEGIS_AF_IPV6
    uint8_t  address[16];   // IPv4 in first 4 bytes (network byte order) or 16-byte IPv6
    uint16_t port;          // Host byte order
    uint8_t  protocol;      // AEGIS_PROTO_UDP or AEGIS_PROTO_TCP
    uint8_t  reserved;
} AegisWfpEndpoint;

typedef struct AegisWfpDnsResolver {
    uint32_t addressFamily; // AEGIS_AF_IPV4 or AEGIS_AF_IPV6
    uint8_t  address[16];   // IPv4 in first 4 bytes (network byte order) or 16-byte IPv6
    uint8_t  prefixLength;  // 32 for single IPv4, 128 for single IPv6 (0 -> default full host mask)
    uint8_t  reserved[3];
} AegisWfpDnsResolver;

typedef struct AegisWfpPolicy {
    uint32_t                   structSize;
    uint32_t                   killSwitchMode;      // AEGIS_KS_*
    uint32_t                   allowLan;            // 0 or 1
    uint32_t                   blockIpv6Leaks;      // 0 or 1
    uint32_t                   blockOutsideDns;     // 0 or 1
    uint32_t                   splitTunnelMode;     // AEGIS_SPLIT_*
    uint64_t                   tunInterfaceLuid;    // NET_LUID.Value (0 if none)
    const wchar_t*             daemonAppPath;       // Full path to aegiswarp-core.exe
    const AegisWfpEndpoint*    tunnelEndpoints;
    uint32_t                   tunnelEndpointCount;
    const AegisWfpDnsResolver* dnsResolvers;
    uint32_t                   dnsResolverCount;
    const wchar_t* const*      splitAppPaths;
    uint32_t                   splitAppPathCount;
} AegisWfpPolicy;

typedef struct AegisWfpApplyResult {
    uint32_t appliedRuleCount;
    uint32_t removedRuleCount;
    uint32_t sublayerWeight;
    uint32_t win32Error;
    uint32_t isPermanent;
    uint32_t reserved;
} AegisWfpApplyResult;

typedef struct AegisWfpStatus {
    uint32_t bfeServiceState;
    uint32_t dynamicSessionActive;
    uint32_t dynamicFilterCount;
    uint32_t permanentFilterCount;
    int32_t  lastErrorCode;
    uint32_t lastWin32Error;
} AegisWfpStatus;

// Exposed deterministic rule representation produced by the exact planner used for kernel application.
typedef struct AegisWfpPlannedRule {
    uint32_t layerId;           // AEGIS_LAYER_*
    uint32_t action;            // AEGIS_ACTION_*
    uint8_t  weight;            // 1..16
    uint8_t  protocol;          // 0=any, 6=TCP, 17=UDP
    uint16_t remotePort;        // 0=any
    uint16_t localPort;         // 0=any
    uint8_t  hasRemoteAddress;  // 0 when /0 (condition omitted!), 1 when bounded
    uint8_t  addressFamily;     // AEGIS_AF_IPV4 or AEGIS_AF_IPV6
    uint8_t  remoteAddress[16]; // Masked address bytes
    uint8_t  remotePrefixLen;   // 1..32 (IPv4) or 1..128 (IPv6); 0 if !hasRemoteAddress
    uint8_t  hasLocalInterface; // 1 if bound to tunInterfaceLuid
    uint8_t  hasAppId;          // 1 if bound to appPath
    uint8_t  reserved;
    uint64_t localInterfaceLuid;
    char     ruleName[64];
} AegisWfpPlannedRule;

AEGIS_WFP_API uint32_t AEGIS_WFP_CALL AegisWfpGetAbiVersion(void);
AEGIS_WFP_API int32_t  AEGIS_WFP_CALL AegisWfpCheckBfeRunning(uint32_t* outServiceState);
AEGIS_WFP_API int32_t  AEGIS_WFP_CALL AegisWfpApplyPolicy(const AegisWfpPolicy* policy, AegisWfpApplyResult* outResult);
AEGIS_WFP_API int32_t  AEGIS_WFP_CALL AegisWfpRemovePermanentFilters(void);
AEGIS_WFP_API int32_t  AEGIS_WFP_CALL AegisWfpRemoveAllObjects(void);
AEGIS_WFP_API int32_t  AEGIS_WFP_CALL AegisWfpGetStatus(AegisWfpStatus* outStatus);
AEGIS_WFP_API uint32_t AEGIS_WFP_CALL AegisWfpGetLastErrorMessage(wchar_t* buffer, uint32_t bufferChars);
AEGIS_WFP_API int32_t  AEGIS_WFP_CALL AegisWfpDryRunPolicy(
    const AegisWfpPolicy* policy,
    AegisWfpPlannedRule*  outRules,
    uint32_t              maxRules,
    uint32_t*             outRuleCount);

#ifdef __cplusplus
}
#endif
