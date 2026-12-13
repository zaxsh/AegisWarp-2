package dns

import (
	"net/netip"
	"strings"

	mdns "github.com/miekg/dns"
)

var (
	privatePrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
	}

	// Known ISP DNS hijack / censorship sinkhole IPs.
	knownHijackIPs = map[netip.Addr]struct{}{
		netip.MustParseAddr("195.175.254.2"): {}, // Common ISP blockpage redirect
		netip.MustParseAddr("195.175.254.3"): {},
		netip.MustParseAddr("212.156.4.1"):   {},
	}

	localSuffixes = []string{
		".local",
		".lan",
		".home",
		".home.arpa",
		".internal",
		".localdomain",
		".corp",
		".intranet",
	}

	// Legitimate public service domains that intentionally return RFC 4193 ULA / special IPs
	// (e.g. Microsoft Windows NCSI IPv6 probe dns.msftncsi.com -> fd3e:4f5a:5b81::1).
	bogonExemptDomains = map[string]struct{}{
		"dns.msftncsi.com": {},
	}
)

// IsLocalDomain reports whether a hostname is an explicitly local/private name
// where RFC1918 or loopback answers are legitimate.
func IsLocalDomain(domain string) bool {
	d := NormalizeDomain(domain)
	if d == "" || d == "localhost" || !strings.Contains(d, ".") {
		return true
	}
	for _, sfx := range localSuffixes {
		if strings.HasSuffix(d, sfx) {
			return true
		}
	}
	return false
}

// IsBogonOrPoisonedIP reports whether addr is a non-routable/sinkhole IP
// when returned for a public domain.
func IsBogonOrPoisonedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if _, hijack := knownHijackIPs[addr]; hijack {
		return true
	}
	for _, pfx := range privatePrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// ResponseHasPoisonedBogon checks all A and AAAA answer records in msg.
// Returns (true, poisonedIP) if a public domain resolved to a bogon or ISP hijack sinkhole IP.
func ResponseHasPoisonedBogon(domain string, msg *mdns.Msg) (bool, string) {
	if msg == nil || IsLocalDomain(domain) {
		return false, ""
	}
	if _, exempt := bogonExemptDomains[NormalizeDomain(domain)]; exempt {
		return false, ""
	}
	for _, rr := range msg.Answer {
		switch r := rr.(type) {
		case *mdns.A:
			if addr, ok := netip.AddrFromSlice(r.A); ok && IsBogonOrPoisonedIP(addr) {
				return true, addr.String()
			}
		case *mdns.AAAA:
			if addr, ok := netip.AddrFromSlice(r.AAAA); ok && IsBogonOrPoisonedIP(addr) {
				return true, addr.String()
			}
		}
	}
	return false, ""
}
