package router

import (
	"strings"
	"sync"

	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
)

// ResidentialCatalog matches domains that require a native residential ISP IP
// (banking, e-government, payment gateways, anti-cheat gaming, major streaming)
// so SmartHybrid keeps them Direct (~0 ms overhead, zero VPN blocks).
type ResidentialCatalog struct {
	mu       sync.RWMutex
	suffixes map[string]struct{}
	custom   map[string]struct{}
}

func NewResidentialCatalog(customDomains []string) *ResidentialCatalog {
	c := &ResidentialCatalog{
		suffixes: make(map[string]struct{}, len(defaultResidentialSuffixes)),
		custom:   make(map[string]struct{}, len(customDomains)),
	}
	for _, s := range defaultResidentialSuffixes {
		c.suffixes[dns.NormalizeDomain(s)] = struct{}{}
	}
	c.SetCustomDomains(customDomains)
	return c
}

func (c *ResidentialCatalog) SetCustomDomains(domains []string) {
	c.mu.Lock()
	c.custom = make(map[string]struct{}, len(domains))
	for _, d := range domains {
		norm := dns.NormalizeDomain(d)
		if norm != "" {
			c.custom[norm] = struct{}{}
		}
	}
	c.mu.Unlock()
}

// Match reports whether domain (or any parent suffix) belongs to the residential-IP-sensitive catalog.
func (c *ResidentialCatalog) Match(domain string) bool {
	d := dns.NormalizeDomain(domain)
	if d == "" {
		return false
	}

	c.mu.RLock()
	defer c.mu.RUnlock()

	cur := d
	for {
		if _, ok := c.suffixes[cur]; ok {
			return true
		}
		if _, ok := c.custom[cur]; ok {
			return true
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 {
			break
		}
		cur = cur[dot+1:]
	}
	return false
}

var defaultResidentialSuffixes = []string{
	// Turkish e-Government & Public Services
	"turkiye.gov.tr",
	"gov.tr",
	"gib.gov.tr",
	"sgk.gov.tr",
	"enabiz.gov.tr",
	"mhrs.gov.tr",
	"uyap.gov.tr",
	"nvi.gov.tr",
	"bel.tr",

	// Turkish Banking & FinTech
	"garantibbva.com.tr",
	"isbank.com.tr",
	"akbank.com",
	"yapikredi.com.tr",
	"ziraatbank.com.tr",
	"vakifbank.com.tr",
	"halkbank.com.tr",
	"qnb.com.tr",
	"qnbfinansbank.com",
	"denizbank.com",
	"enpara.com",
	"papara.com",
	"teb.com.tr",
	"ing.com.tr",
	"kuveytturk.com.tr",
	"albarakaturk.com.tr",
	"odeabank.com.tr",
	"fibabanka.com.tr",
	"iyzico.com",
	"paytr.com",

	// Global Banking & Payments
	"paypal.com",
	"stripe.com",
	"chase.com",
	"bankofamerica.com",
	"wellsfargo.com",
	"citibank.com",
	"hsbc.com",
	"barclays.co.uk",
	"revolut.com",
	"wise.com",
	"mastercard.com",
	"visa.com",

	// Anti-Cheat & Low-Latency Gaming
	"riotgames.com",
	"leagueoflegends.com",
	"valorant.com",
	"steampowered.com",
	"steamcommunity.com",
	"epicgames.com",
	"battle.net",
	"blizzard.com",
	"faceit.com",
	"ea.com",
	"ubisoft.com",

	// Streaming, AI & VPN-Sensitive Portals
	"netflix.com",
	"disneyplus.com",
	"primevideo.com",
	"max.com",
	"blutv.com",
	"exxen.com",
	"gain.tv",
	"todtv.com.tr",
	"beinconnect.com.tr",
	"sahibinden.com",
	"deepai.org",
}
