//go:build windows

package dns

import "golang.org/x/sys/windows"

var (
	modDNSAPI               = windows.NewLazySystemDLL("dnsapi.dll")
	procDNSFlushResolver    = modDNSAPI.NewProc("DnsFlushResolverCache")
)

// FlushWindowsDNSCache clears the Windows DNS Client Resolver Cache instantaneously
// via dnsapi.dll!DnsFlushResolverCache so newly connected NetShield / Content Shield rules
// take effect immediately without stale pre-connect IP answers.
func FlushWindowsDNSCache() bool {
	if err := procDNSFlushResolver.Find(); err != nil {
		return false
	}
	r1, _, _ := procDNSFlushResolver.Call()
	return r1 != 0
}
