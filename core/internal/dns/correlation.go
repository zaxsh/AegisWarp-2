package dns

import (
	"net/netip"
	"sync"
	"time"
)

type corrEntry struct {
	domain    string
	expiresAt time.Time
	poisoned  bool
}

type domainIPsEntry struct {
	ips       []netip.Addr
	expiresAt time.Time
}

// CorrelationTable maintains a bounded TTL-aware IP -> Domain map (and Domain -> []IP map
// for Multi-IP Happy Eyeballs hedging) populated from DNS responses so Engine C (Smart Router)
// knows the hostname immediately before TLS SNI arrives and can race alternate CDN IPs.
type CorrelationTable struct {
	mu           sync.RWMutex
	maxEntries   int
	ipToDomain   map[netip.Addr]corrEntry
	domainToIPs  map[string]domainIPsEntry
	poisonedHost map[string]time.Time
}

func NewCorrelationTable(maxEntries int) *CorrelationTable {
	if maxEntries <= 0 {
		maxEntries = 16384
	}
	return &CorrelationTable{
		maxEntries:   maxEntries,
		ipToDomain:   make(map[netip.Addr]corrEntry, 1024),
		domainToIPs:  make(map[string]domainIPsEntry, 512),
		poisonedHost: make(map[string]time.Time, 128),
	}
}

// Record stores an IP -> domain mapping with a bounded TTL.
func (c *CorrelationTable) Record(ip netip.Addr, domain string, ttl time.Duration, poisoned bool) {
	if !ip.IsValid() {
		return
	}
	d := NormalizeDomain(domain)
	if d == "" {
		return
	}
	if ttl < 30*time.Second {
		ttl = 30 * time.Second
	}
	if ttl > 30*time.Minute {
		ttl = 30 * time.Minute
	}
	now := time.Now()
	ip = ip.Unmap()

	c.mu.Lock()
	if len(c.ipToDomain) >= c.maxEntries {
		// Evict expired entries first; if still full, evict a small batch.
		evicted := 0
		for k, v := range c.ipToDomain {
			if now.After(v.expiresAt) {
				delete(c.ipToDomain, k)
				evicted++
			}
		}
		if evicted == 0 {
			for k := range c.ipToDomain {
				delete(c.ipToDomain, k)
				evicted++
				if evicted >= 256 {
					break
				}
			}
		}
	}
	c.ipToDomain[ip] = corrEntry{
		domain:    d,
		expiresAt: now.Add(ttl),
		poisoned:  poisoned,
	}
	if poisoned {
		c.poisonedHost[d] = now.Add(15 * time.Minute)
	}
	c.mu.Unlock()
}

// MarkPoisoned flags a domain as having triggered bogon/ISP DNS poisoning.
func (c *CorrelationTable) MarkPoisoned(domain string) {
	d := NormalizeDomain(domain)
	if d == "" {
		return
	}
	c.mu.Lock()
	c.poisonedHost[d] = time.Now().Add(15 * time.Minute)
	c.mu.Unlock()
}

// LookupIP returns the correlated domain and poisoned status for an IP.
func (c *CorrelationTable) LookupIP(ip netip.Addr) (string, bool) {
	if !ip.IsValid() {
		return "", false
	}
	ip = ip.Unmap()
	now := time.Now()

	c.mu.RLock()
	e, ok := c.ipToDomain[ip]
	c.mu.RUnlock()
	if !ok || now.After(e.expiresAt) {
		return "", false
	}
	return e.domain, true
}

// WasPoisoned reports whether domain recently experienced DNS poisoning on an upstream.
func (c *CorrelationTable) WasPoisoned(domain string) bool {
	d := NormalizeDomain(domain)
	if d == "" {
		return false
	}
	c.mu.RLock()
	exp, ok := c.poisonedHost[d]
	c.mu.RUnlock()
	return ok && time.Now().Before(exp)
}

// RecordDomainIPs stores all resolved A/AAAA addresses for domain so SmartRouter can race
// alternate healthy CDN IPs during Happy Eyeballs hedging and fall back across IPv6/IPv4
// families without AAAA responses wiping out previously recorded A records (or vice versa).
func (c *CorrelationTable) RecordDomainIPs(domain string, ips []netip.Addr, ttl time.Duration) {
	d := NormalizeDomain(domain)
	if d == "" || len(ips) == 0 {
		return
	}
	if ttl < 30*time.Second {
		ttl = 30 * time.Second
	}
	if ttl > 30*time.Minute {
		ttl = 30 * time.Minute
	}

	var newV4, newV6 []netip.Addr
	appendUnique := func(dst []netip.Addr, ip netip.Addr) []netip.Addr {
		if len(dst) >= 8 {
			return dst
		}
		for _, ex := range dst {
			if ex == ip {
				return dst
			}
		}
		return append(dst, ip)
	}
	for _, ip := range ips {
		if !ip.IsValid() {
			continue
		}
		u := ip.Unmap()
		if u.Is4() {
			newV4 = appendUnique(newV4, u)
		} else if u.Is6() {
			newV6 = appendUnique(newV6, u)
		}
	}
	if len(newV4) == 0 && len(newV6) == 0 {
		return
	}

	now := time.Now()
	c.mu.Lock()
	if existing, ok := c.domainToIPs[d]; ok && now.Before(existing.expiresAt) {
		// Preserve non-expired addresses from the other address family when A and AAAA arrive separately.
		if len(newV4) == 0 {
			for _, ip := range existing.ips {
				if ip.Is4() {
					newV4 = appendUnique(newV4, ip)
				}
			}
		}
		if len(newV6) == 0 {
			for _, ip := range existing.ips {
				if ip.Is6() {
					newV6 = appendUnique(newV6, ip)
				}
			}
		}
	}
	merged := make([]netip.Addr, 0, len(newV4)+len(newV6))
	merged = append(merged, newV4...)
	merged = append(merged, newV6...)

	if len(c.domainToIPs) >= c.maxEntries/2 {
		evicted := 0
		for k, v := range c.domainToIPs {
			if now.After(v.expiresAt) {
				delete(c.domainToIPs, k)
				evicted++
			}
		}
		if evicted == 0 {
			for k := range c.domainToIPs {
				delete(c.domainToIPs, k)
				evicted++
				if evicted >= 128 {
					break
				}
			}
		}
	}
	c.domainToIPs[d] = domainIPsEntry{
		ips:       merged,
		expiresAt: now.Add(ttl),
	}
	c.mu.Unlock()
}

// LookupDomainIPs returns a copy of currently valid resolved IPs for domain (or nil if expired/unknown).
func (c *CorrelationTable) LookupDomainIPs(domain string) []netip.Addr {
	d := NormalizeDomain(domain)
	if d == "" {
		return nil
	}
	now := time.Now()
	c.mu.RLock()
	ent, ok := c.domainToIPs[d]
	c.mu.RUnlock()
	if !ok || now.After(ent.expiresAt) || len(ent.ips) == 0 {
		return nil
	}
	return ent.ips
}
