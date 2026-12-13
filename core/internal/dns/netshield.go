package dns

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
)

// Category defines NetShield block categories ordered strictly by severity precedence:
// MalwareAndPhishing > Tracker > Advertisement > Adult > None.
type Category uint8

const (
	CategoryNone Category = iota
	CategoryAdult
	CategoryAdvertisement
	CategoryTracker
	CategoryMalwareAndPhishing
)

func (c Category) String() string {
	switch c {
	case CategoryMalwareAndPhishing:
		return "MalwareAndPhishing"
	case CategoryTracker:
		return "Tracker"
	case CategoryAdvertisement:
		return "Advertisement"
	case CategoryAdult:
		return "Adult"
	default:
		return "None"
	}
}

// ParseCategory converts a category string back into a Category value.
func ParseCategory(s string) Category {
	switch strings.TrimSpace(strings.ToLower(s)) {
	case "malwareandphishing", "malware":
		return CategoryMalwareAndPhishing
	case "tracker", "trackers":
		return CategoryTracker
	case "advertisement", "ads", "ad":
		return CategoryAdvertisement
	case "adult":
		return CategoryAdult
	default:
		return CategoryAdvertisement
	}
}

// NetShieldStats holds monotonic per-category blocked counts.
type NetShieldStats struct {
	MalwareBlocked  uint64 `json:"malware_blocked"`
	TrackersBlocked uint64 `json:"trackers_blocked"`
	AdsBlocked      uint64 `json:"ads_blocked"`
	AdultBlocked    uint64 `json:"adult_blocked"`
	TotalBlocked    uint64 `json:"total_blocked"`
	DomainCount     int    `json:"domain_count"`
}

type trieNode struct {
	children map[string]*trieNode
	category Category
}

type allowNode struct {
	children map[string]*allowNode
	allowed  bool
}

type nsSnapshot struct {
	root        *trieNode
	allowRoot   *allowNode
	allowExact  map[string]struct{}
	domainCount int
}

// NetShield is a lock-free copy-on-write reversed-label domain suffix trie
// providing sub-millisecond lookups across 300,000+ domains with strict category precedence,
// an exception/allowlist trie to guarantee zero false-positive breakages, and zero reader stalls
// during large background blocklist updates.
type NetShield struct {
	writeMu sync.Mutex
	snap    atomic.Pointer[nsSnapshot]
	level   atomic.Value // stores config.NetShieldLevel

	malwareBlocked  atomic.Uint64
	trackersBlocked atomic.Uint64
	adsBlocked      atomic.Uint64
	adultBlocked    atomic.Uint64
}

// NewNetShield constructs a NetShield instance preloaded with the verified offline seed list
// and protected infrastructure allowlist.
func NewNetShield(level config.NetShieldLevel) *NetShield {
	ns := &NetShield{}
	ns.level.Store(level)
	ns.snap.Store(&nsSnapshot{
		root:       &trieNode{},
		allowRoot:  &allowNode{},
		allowExact: make(map[string]struct{}, 64),
	})
	ns.LoadOfflineSeed()
	return ns
}

func (n *NetShield) SetLevel(level config.NetShieldLevel) {
	n.level.Store(level)
}

func (n *NetShield) Level() config.NetShieldLevel {
	if v := n.level.Load(); v != nil {
		return v.(config.NetShieldLevel)
	}
	return config.NetShieldOff
}

// NormalizeDomain canonicalizes a DNS name (lowercased, trimmed trailing dot).
func NormalizeDomain(domain string) string {
	d := strings.TrimSpace(strings.ToLower(domain))
	d = strings.TrimSuffix(d, ".")
	return d
}

// cowBuilder builds a new immutable nsSnapshot using structural sharing (copy-on-write):
// any node touched during a single write batch is cloned at most once so readers traversing
// the previous snapshot never observe mutations and never block on locks.
type cowBuilder struct {
	root        *trieNode
	allowRoot   *allowNode
	allowExact  map[string]struct{}
	domainCount int
	exactCloned bool
	ownedTrie   map[*trieNode]struct{}
	ownedAllow  map[*allowNode]struct{}
}

func newCowBuilder(base *nsSnapshot) *cowBuilder {
	return &cowBuilder{
		root:        base.root,
		allowRoot:   base.allowRoot,
		allowExact:  base.allowExact,
		domainCount: base.domainCount,
		ownedTrie:   make(map[*trieNode]struct{}, 16),
		ownedAllow:  make(map[*allowNode]struct{}, 8),
	}
}

func (b *cowBuilder) ensureMutableTrie(node *trieNode) *trieNode {
	if node == nil {
		nn := &trieNode{}
		b.ownedTrie[nn] = struct{}{}
		return nn
	}
	if _, owned := b.ownedTrie[node]; owned {
		return node
	}
	cp := &trieNode{category: node.category}
	if len(node.children) > 0 {
		cp.children = make(map[string]*trieNode, len(node.children)+1)
		for k, v := range node.children {
			cp.children[k] = v
		}
	}
	b.ownedTrie[cp] = struct{}{}
	return cp
}

func (b *cowBuilder) ensureMutableAllow(node *allowNode) *allowNode {
	if node == nil {
		nn := &allowNode{}
		b.ownedAllow[nn] = struct{}{}
		return nn
	}
	if _, owned := b.ownedAllow[node]; owned {
		return node
	}
	cp := &allowNode{allowed: node.allowed}
	if len(node.children) > 0 {
		cp.children = make(map[string]*allowNode, len(node.children)+1)
		for k, v := range node.children {
			cp.children[k] = v
		}
	}
	b.ownedAllow[cp] = struct{}{}
	return cp
}

func (b *cowBuilder) addAllowExact(d string) {
	if !b.exactCloned {
		cp := make(map[string]struct{}, len(b.allowExact)+8)
		for k := range b.allowExact {
			cp[k] = struct{}{}
		}
		b.allowExact = cp
		b.exactCloned = true
	}
	b.allowExact[d] = struct{}{}
}

func (b *cowBuilder) insertAllow(labels []string) {
	b.allowRoot = b.ensureMutableAllow(b.allowRoot)
	cur := b.allowRoot
	for i := len(labels) - 1; i >= 0; i-- {
		lbl := labels[i]
		if lbl == "" {
			return
		}
		if cur.children == nil {
			cur.children = make(map[string]*allowNode, 2)
		}
		next := b.ensureMutableAllow(cur.children[lbl])
		cur.children[lbl] = next
		cur = next
	}
	cur.allowed = true
}

func (b *cowBuilder) insertDomain(labels []string, cat Category) bool {
	b.root = b.ensureMutableTrie(b.root)
	cur := b.root
	for i := len(labels) - 1; i >= 0; i-- {
		lbl := labels[i]
		if lbl == "" {
			return false
		}
		if cur.children == nil {
			cur.children = make(map[string]*trieNode, 2)
		}
		next := b.ensureMutableTrie(cur.children[lbl])
		cur.children[lbl] = next
		cur = next
	}
	if cur.category == CategoryNone {
		cur.category = cat
		b.domainCount++
		return true
	}
	// Strict category priority: never downgrade a higher-severity match.
	if cat > cur.category {
		cur.category = cat
	}
	return false
}

func (b *cowBuilder) finish() *nsSnapshot {
	return &nsSnapshot{
		root:        b.root,
		allowRoot:   b.allowRoot,
		allowExact:  b.allowExact,
		domainCount: b.domainCount,
	}
}

// Allow registers a domain in the NetShield exception allowlist.
// When includeSubdomains is true, domain and all its subdomains are protected from blocking.
func (n *NetShield) Allow(domain string, includeSubdomains bool) {
	d := NormalizeDomain(domain)
	if d == "" || !strings.Contains(d, ".") {
		return
	}
	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	b := newCowBuilder(n.snap.Load())
	if includeSubdomains {
		b.insertAllow(strings.Split(d, "."))
	} else {
		b.addAllowExact(d)
	}
	n.snap.Store(b.finish())
}

func isAllowedInSnap(s *nsSnapshot, d string) bool {
	if _, exact := s.allowExact[d]; exact {
		return true
	}
	cur := s.allowRoot
	if cur == nil {
		return false
	}
	end := len(d)
	for end > 0 {
		dot := strings.LastIndexByte(d[:end], '.')
		lbl := d[dot+1 : end]
		if cur.children == nil {
			break
		}
		next := cur.children[lbl]
		if next == nil {
			break
		}
		cur = next
		if cur.allowed {
			return true
		}
		if dot < 0 {
			break
		}
		end = dot
	}
	return false
}

// IsAllowed reports whether domain is explicitly protected by the exception allowlist.
func (n *NetShield) IsAllowed(domain string) bool {
	d := NormalizeDomain(domain)
	if d == "" {
		return false
	}
	return isAllowedInSnap(n.snap.Load(), d)
}

// Insert adds domain with the given category, preserving strictly higher-severity categories
// whenever a domain appears across multiple feeds (Malware > Tracker > Advertisement > Adult).
func (n *NetShield) Insert(domain string, cat Category) bool {
	if cat == CategoryNone {
		return false
	}
	d := NormalizeDomain(domain)
	if d == "" || strings.ContainsAny(d, " \t/\\:") {
		return false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return false
	}

	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	b := newCowBuilder(n.snap.Load())
	added := b.insertDomain(labels, cat)
	n.snap.Store(b.finish())
	return added
}

// Lookup returns the highest-severity matching category for domain or any of its parent suffixes,
// honoring the exception allowlist first. 100% lock-free on the hot path!
func (n *NetShield) Lookup(domain string) Category {
	d := NormalizeDomain(domain)
	if d == "" {
		return CategoryNone
	}

	s := n.snap.Load()
	if isAllowedInSnap(s, d) {
		return CategoryNone
	}

	cur := s.root
	best := CategoryNone

	// Walk labels in reverse without allocating a []string slice on the hot lookup path.
	end := len(d)
	for end > 0 {
		dot := strings.LastIndexByte(d[:end], '.')
		lbl := d[dot+1 : end]
		if cur.children == nil {
			break
		}
		next := cur.children[lbl]
		if next == nil {
			break
		}
		cur = next
		if cur.category > best {
			best = cur.category
		}
		if dot < 0 {
			break
		}
		end = dot
	}
	return best
}

// CheckBlocked evaluates whether domain is blocked under the active NetShield level
// WITHOUT incrementing stats counters.
func (n *NetShield) CheckBlocked(domain string) (bool, Category) {
	lvl := n.Level()
	if lvl == config.NetShieldOff {
		return false, CategoryNone
	}
	cat := n.Lookup(domain)
	if cat == CategoryNone {
		return false, CategoryNone
	}

	blocked := false
	switch lvl {
	case config.NetShieldMalwareAndPhishing:
		blocked = (cat == CategoryMalwareAndPhishing)
	case config.NetShieldMalwareAdsAndTrackers:
		blocked = (cat == CategoryMalwareAndPhishing || cat == CategoryTracker || cat == CategoryAdvertisement)
	case config.NetShieldMalwareAdsTrackersAdult:
		blocked = true
	}
	if !blocked {
		return false, CategoryNone
	}
	return true, cat
}

// RecordBlock atomically increments the NetShield counter for cat (used by both DNS/SNI
// blocking and Content Shield YouTube/surrogate ad stripping).
func (n *NetShield) RecordBlock(cat Category) {
	switch cat {
	case CategoryMalwareAndPhishing:
		n.malwareBlocked.Add(1)
	case CategoryTracker:
		n.trackersBlocked.Add(1)
	case CategoryAdvertisement:
		n.adsBlocked.Add(1)
	case CategoryAdult:
		n.adultBlocked.Add(1)
	}
}

// ShouldBlock checks whether domain is blocked under the active NetShield level
// and atomically increments the matching category counter if blocked.
func (n *NetShield) ShouldBlock(domain string) (bool, Category) {
	blocked, cat := n.CheckBlocked(domain)
	if !blocked {
		return false, CategoryNone
	}
	n.RecordBlock(cat)
	return true, cat
}

// Stats returns a point-in-time snapshot of NetShield block counters.
func (n *NetShield) Stats() NetShieldStats {
	mal := n.malwareBlocked.Load()
	trk := n.trackersBlocked.Load()
	ads := n.adsBlocked.Load()
	adu := n.adultBlocked.Load()
	cnt := n.snap.Load().domainCount

	return NetShieldStats{
		MalwareBlocked:  mal,
		TrackersBlocked: trk,
		AdsBlocked:      ads,
		AdultBlocked:    adu,
		TotalBlocked:    mal + trk + ads + adu,
		DomainCount:     cnt,
	}
}

// LoadList parses Hosts-format ("0.0.0.0 example.com"), Adblock DNS-format ("||example.com^"
// and "@@||exception.com^"), and bare-domain lists into a copy-on-write snapshot under cat
// while honoring strict category precedence and zero reader stalls.
// If expectedSHA256 is non-empty, the raw stream digest is verified before ingesting.
func (n *NetShield) LoadList(r io.Reader, cat Category, expectedSHA256 string) (int, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 64*1024*1024))
	if err != nil {
		return 0, err
	}
	if expectedSHA256 != "" {
		sum := sha256.Sum256(raw)
		actual := hex.EncodeToString(sum[:])
		if !strings.EqualFold(actual, strings.TrimSpace(expectedSHA256)) {
			return 0, fmt.Errorf("filter list SHA-256 mismatch: got %s want %s", actual, expectedSHA256)
		}
	}

	// Parse lines outside any lock so readers stay 100% unblocked!
	type parsedEntry struct {
		labels  []string
		isAllow bool
	}
	entries := make([]parsedEntry, 0, 1024)
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	scanner.Buffer(make([]byte, 64*1024), 512*1024)
	for scanner.Scan() {
		domain, isAllow, ok := parseBlocklistLine(scanner.Text())
		if !ok {
			continue
		}
		labels := strings.Split(domain, ".")
		if len(labels) < 2 {
			continue
		}
		entries = append(entries, parsedEntry{labels: labels, isAllow: isAllow})
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}

	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	b := newCowBuilder(n.snap.Load())
	inserted := 0
	for _, e := range entries {
		if e.isAllow {
			b.insertAllow(e.labels)
			continue
		}
		if b.insertDomain(e.labels, cat) {
			inserted++
		}
	}
	n.snap.Store(b.finish())
	return inserted, nil
}

func isValidDNSModifierSet(mods string) bool {
	if mods == "" {
		return true
	}
	for _, part := range strings.Split(mods, ",") {
		p := strings.TrimSpace(strings.ToLower(part))
		switch p {
		case "", "important", "all":
			continue
		default:
			// Reject path/context/script/third-party/badfilter/dnsrewrite/dnstype rules at DNS level
			// so we never over-block entire domains!
			return false
		}
	}
	return true
}

func parseAdblockDomain(raw string) (string, bool) {
	// Reject cosmetic or path-scoped rules (e.g. ||youtube.com/pagead/ or ||example.com##.ad).
	if strings.ContainsAny(raw, "/#?*% ") {
		return "", false
	}
	mods := ""
	domPart := raw
	if dollar := strings.IndexByte(raw, '$'); dollar >= 0 {
		domPart = raw[:dollar]
		mods = raw[dollar+1:]
	}
	if !isValidDNSModifierSet(mods) {
		return "", false
	}
	// Pure DNS Adblock rule must terminate with ^ (e.g. ||example.com^ or ||example.com^$important).
	if strings.HasSuffix(domPart, "^") {
		domPart = strings.TrimSuffix(domPart, "^")
	} else if strings.Contains(domPart, "^") {
		return "", false
	}
	d := NormalizeDomain(domPart)
	if !isPlausibleDomain(d) {
		return "", false
	}
	return d, true
}

func isPlausibleDomain(d string) bool {
	if len(d) < 4 || len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	if d == "localhost" || d == "localhost.localdomain" || d == "broadcasthost" || d == "local" {
		return false
	}
	if strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") || strings.Contains(d, "..") {
		return false
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func parseBlocklistLine(line string) (domain string, isAllow bool, ok bool) {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "!") || strings.HasPrefix(s, "[") {
		return "", false, false
	}
	// Skip cosmetic hiding / scriptlet lines.
	if strings.Contains(s, "##") || strings.Contains(s, "#@#") || strings.Contains(s, "#?#") {
		return "", false, false
	}

	// Adblock exception rule: @@||domain.example^
	if strings.HasPrefix(s, "@@||") {
		if d, valid := parseAdblockDomain(strings.TrimPrefix(s, "@@||")); valid {
			return d, true, true
		}
		return "", false, false
	}
	if strings.HasPrefix(s, "@@") {
		return "", false, false
	}

	// Strip inline comments for hosts/domain lines.
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if s == "" {
		return "", false, false
	}

	// Adblock DNS format: ||domain.example^ (or ||domain.example^$important)
	if strings.HasPrefix(s, "||") {
		if d, valid := parseAdblockDomain(strings.TrimPrefix(s, "||")); valid {
			return d, false, true
		}
		return "", false, false
	}

	// Hosts format: "0.0.0.0 domain.example" or "127.0.0.1 domain.example"
	fields := strings.Fields(s)
	if len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" || fields[0] == "::" || fields[0] == "::1") {
		d := NormalizeDomain(fields[1])
		if !isPlausibleDomain(d) {
			return "", false, false
		}
		return d, false, true
	}

	// Bare domain list line.
	if len(fields) == 1 {
		d := NormalizeDomain(fields[0])
		if isPlausibleDomain(d) {
			return d, false, true
		}
	}
	return "", false, false
}

// LoadOfflineSeed loads the curated built-in fallback blocklist and critical infrastructure
// allowlist so NetShield protects immediately with zero network dependency on startup.
func (n *NetShield) LoadOfflineSeed() {
	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	b := newCowBuilder(n.snap.Load())
	for _, d := range offlineSeedAllowExact {
		if norm := NormalizeDomain(d); norm != "" {
			b.addAllowExact(norm)
		}
	}
	for _, d := range offlineSeedAllowSuffix {
		if norm := NormalizeDomain(d); norm != "" {
			b.insertAllow(strings.Split(norm, "."))
		}
	}
	for _, d := range offlineSeedMalware {
		if norm := NormalizeDomain(d); norm != "" {
			b.insertDomain(strings.Split(norm, "."), CategoryMalwareAndPhishing)
		}
	}
	for _, d := range offlineSeedTrackers {
		if norm := NormalizeDomain(d); norm != "" {
			b.insertDomain(strings.Split(norm, "."), CategoryTracker)
		}
	}
	for _, d := range offlineSeedAds {
		if norm := NormalizeDomain(d); norm != "" {
			b.insertDomain(strings.Split(norm, "."), CategoryAdvertisement)
		}
	}
	for _, d := range offlineSeedAdult {
		if norm := NormalizeDomain(d); norm != "" {
			b.insertDomain(strings.Split(norm, "."), CategoryAdult)
		}
	}
	n.snap.Store(b.finish())
}
