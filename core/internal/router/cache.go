package router

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
	_ "modernc.org/sqlite"
)

// RouteDecision represents how Engine C routes a domain.
type RouteDecision string

const (
	RouteAuto          RouteDecision = "Auto"
	RouteDirect        RouteDecision = "Direct"
	RouteDpiBypass     RouteDecision = "DpiBypass"
	RouteAnycastTunnel RouteDecision = "AnycastTunnel"
	RouteBlocked       RouteDecision = "Blocked"
)

// DomainRecord represents a persisted or observed domain routing record.
type DomainRecord struct {
	Domain       string        `json:"domain"`
	Route        RouteDecision `json:"route"`
	Pinned       bool          `json:"pinned"`
	Hits         int64         `json:"hits"`
	LastReason   string        `json:"last_reason,omitempty"`
	ExpiresAtUTC time.Time     `json:"expires_at_utc,omitempty"`
	UpdatedAtUTC time.Time     `json:"updated_at_utc"`
}

// RouteCache persists learned domain escalations and 1-click user overrides in pure-Go SQLite
// backed by a write-through in-memory map so hot-path lookups complete in ~30 ns with zero
// SQLite mutex contention, and observation writes are batched asynchronously.
type RouteCache struct {
	memMu   sync.RWMutex
	mem     map[string]DomainRecord
	dirty   map[string]DomainRecord
	deleted map[string]struct{}

	dbMu   sync.Mutex
	db     *sql.DB
	closed bool

	stopCh chan struct{}
	doneCh chan struct{}
}

// OpenRouteCache opens (or creates) the SQLite database at dbPath (or ":memory:" for tests).
func OpenRouteCache(dbPath string) (*RouteCache, error) {
	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
			return nil, err
		}
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite route cache: %w", err)
	}
	// Single writer pool avoids SQLITE_BUSY under concurrent goroutines.
	db.SetMaxOpenConns(1)

	pragmas := []string{
		`PRAGMA journal_mode=WAL;`,
		`PRAGMA synchronous=NORMAL;`,
		`PRAGMA busy_timeout=3000;`,
	}
	for _, p := range pragmas {
		_, _ = db.Exec(p)
	}

	schema := `
CREATE TABLE IF NOT EXISTS domain_routes (
	domain TEXT PRIMARY KEY,
	route TEXT NOT NULL,
	pinned INTEGER NOT NULL DEFAULT 0,
	hits INTEGER NOT NULL DEFAULT 0,
	last_reason TEXT NOT NULL DEFAULT '',
	expires_at_utc TEXT NOT NULL,
	updated_at_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_domain_routes_updated ON domain_routes(updated_at_utc DESC);
`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init sqlite schema: %w", err)
	}

	rc := &RouteCache{
		mem:     make(map[string]DomainRecord, 256),
		dirty:   make(map[string]DomainRecord, 64),
		deleted: make(map[string]struct{}, 16),
		db:      db,
		stopCh:  make(chan struct{}),
		doneCh:  make(chan struct{}),
	}
	rc.hydrateFromDB()
	go rc.flushLoop()
	return rc, nil
}

func (c *RouteCache) hydrateFromDB() {
	rows, err := c.db.Query(
		`SELECT domain, route, pinned, hits, last_reason, expires_at_utc, updated_at_utc FROM domain_routes`,
	)
	if err != nil {
		return
	}
	defer rows.Close()

	now := time.Now().UTC()
	var expired []string
	for rows.Next() {
		var rec DomainRecord
		var pinnedInt int
		var expStr, updStr string
		if err := rows.Scan(&rec.Domain, &rec.Route, &pinnedInt, &rec.Hits, &rec.LastReason, &expStr, &updStr); err != nil {
			continue
		}
		rec.Pinned = pinnedInt != 0
		rec.ExpiresAtUTC, _ = time.Parse(time.RFC3339Nano, expStr)
		rec.UpdatedAtUTC, _ = time.Parse(time.RFC3339Nano, updStr)
		// Auto-heal polluted unpinned caches left by prior versions where FullAnycastPrivacy
		// persisted policy routes ("full-anycast"), hits extended TTL indefinitely, or transient
		// TCP drops locked uncensored domains onto AnycastTunnel for 2 hours.
		if !rec.Pinned && (rec.LastReason == "full-anycast" || rec.LastReason == "split-include" ||
			rec.LastReason == "cached-tunnel" || rec.LastReason == "cached-dpi" ||
			(rec.Route == RouteAnycastTunnel && !rec.ExpiresAtUTC.IsZero() && rec.ExpiresAtUTC.Sub(now) > 30*time.Minute)) {
			expired = append(expired, rec.Domain)
			continue
		}
		if !rec.Pinned && !rec.ExpiresAtUTC.IsZero() && now.After(rec.ExpiresAtUTC) {
			expired = append(expired, rec.Domain)
			continue
		}
		c.mem[rec.Domain] = rec
	}
	for _, d := range expired {
		_, _ = c.db.Exec(`DELETE FROM domain_routes WHERE domain = ? AND pinned = 0`, d)
	}
}

func (c *RouteCache) flushLoop() {
	defer close(c.doneCh)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			c.flushPending()
		case <-c.stopCh:
			c.flushPending()
			return
		}
	}
}

func (c *RouteCache) flushPending() {
	c.memMu.Lock()
	if len(c.dirty) == 0 && len(c.deleted) == 0 {
		c.memMu.Unlock()
		return
	}
	batch := c.dirty
	dels := c.deleted
	c.dirty = make(map[string]DomainRecord, 32)
	c.deleted = make(map[string]struct{}, 8)
	c.memMu.Unlock()

	c.dbMu.Lock()
	defer c.dbMu.Unlock()
	if c.db == nil {
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		return
	}
	for d := range dels {
		_, _ = tx.Exec(`DELETE FROM domain_routes WHERE domain = ? AND pinned = 0`, d)
	}
	for _, rec := range batch {
		pinnedInt := 0
		if rec.Pinned {
			pinnedInt = 1
		}
		_, _ = tx.Exec(`
INSERT INTO domain_routes (domain, route, pinned, hits, last_reason, expires_at_utc, updated_at_utc)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(domain) DO UPDATE SET
	route = CASE WHEN domain_routes.pinned = 1 AND excluded.pinned = 0 THEN domain_routes.route ELSE excluded.route END,
	pinned = CASE WHEN domain_routes.pinned = 1 THEN 1 ELSE excluded.pinned END,
	hits = MAX(domain_routes.hits, excluded.hits),
	last_reason = CASE WHEN domain_routes.pinned = 1 AND excluded.pinned = 0 THEN domain_routes.last_reason ELSE excluded.last_reason END,
	expires_at_utc = CASE WHEN domain_routes.pinned = 1 AND excluded.pinned = 0 THEN domain_routes.expires_at_utc ELSE excluded.expires_at_utc END,
	updated_at_utc = excluded.updated_at_utc
`, rec.Domain, string(rec.Route), pinnedInt, rec.Hits, rec.LastReason, rec.ExpiresAtUTC.Format(time.RFC3339Nano), rec.UpdatedAtUTC.Format(time.RFC3339Nano))
	}
	_ = tx.Commit()
}

func (c *RouteCache) Close() error {
	c.dbMu.Lock()
	if c.closed {
		c.dbMu.Unlock()
		return nil
	}
	c.closed = true
	c.dbMu.Unlock()

	close(c.stopCh)
	<-c.doneCh

	c.dbMu.Lock()
	defer c.dbMu.Unlock()
	if c.db != nil {
		err := c.db.Close()
		c.db = nil
		return err
	}
	return nil
}

// Get retrieves an active (pinned or non-expired) domain route record directly from RAM (~30 ns).
// Pinned user overrides match both the exact domain and any subdomain (e.g. pinning "deepai.org"
// to Direct also pins "api2.deepai.org"), with an exact pin taking precedence over a parent pin.
func (c *RouteCache) Get(domain string) (DomainRecord, bool) {
	d := dns.NormalizeDomain(domain)
	if d == "" {
		return DomainRecord{}, false
	}

	now := time.Now().UTC()
	c.memMu.RLock()
	rec, ok := c.mem[d]
	if ok && rec.Pinned {
		c.memMu.RUnlock()
		return rec, true
	}

	// Check parent suffixes for a pinned user override so pinning "example.org" -> Direct
	// protects all API/CDN subdomains (e.g. "api2.example.org") even if an unpinned escalation exists.
	cur := d
	for {
		dot := strings.IndexByte(cur, '.')
		if dot < 0 {
			break
		}
		cur = cur[dot+1:]
		if parent, pok := c.mem[cur]; pok && parent.Pinned {
			c.memMu.RUnlock()
			return parent, true
		}
	}
	c.memMu.RUnlock()

	if !ok {
		return DomainRecord{}, false
	}
	if !rec.Pinned && !rec.ExpiresAtUTC.IsZero() && now.After(rec.ExpiresAtUTC) {
		c.memMu.Lock()
		if curRec, still := c.mem[d]; still && !curRec.Pinned && now.After(curRec.ExpiresAtUTC) {
			delete(c.mem, d)
			delete(c.dirty, d)
			c.deleted[d] = struct{}{}
		}
		c.memMu.Unlock()
		return DomainRecord{}, false
	}
	return rec, true
}

// EvictUnpinned removes an automatic (non-pinned) cached route for domain without ever touching
// a pinned user override.
func (c *RouteCache) EvictUnpinned(domain string) {
	d := dns.NormalizeDomain(domain)
	if d == "" {
		return
	}
	c.memMu.Lock()
	if cur, ok := c.mem[d]; ok && !cur.Pinned {
		delete(c.mem, d)
		delete(c.dirty, d)
		c.deleted[d] = struct{}{}
	}
	c.memMu.Unlock()
}

// RecordObservation records or increments hits for an automatically determined route with TTL.
// Pinned user overrides are never overwritten by automatic observations.
// Updates RAM immediately and batches SQLite persistence asynchronously to keep the hot path lock-free.
func (c *RouteCache) RecordObservation(domain string, route RouteDecision, reason string, ttl time.Duration) error {
	d := dns.NormalizeDomain(domain)
	if d == "" {
		return nil
	}
	if ttl <= 0 {
		ttl = 6 * time.Hour
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)

	c.memMu.Lock()
	existing, ok := c.mem[d]
	if ok {
		if existing.Pinned {
			existing.Hits++
			existing.UpdatedAtUTC = now
		} else {
			existing.Route = route
			existing.Hits++
			existing.LastReason = reason
			existing.ExpiresAtUTC = exp
			existing.UpdatedAtUTC = now
		}
		c.mem[d] = existing
		c.dirty[d] = existing
	} else {
		rec := DomainRecord{
			Domain:       d,
			Route:        route,
			Pinned:       false,
			Hits:         1,
			LastReason:   reason,
			ExpiresAtUTC: exp,
			UpdatedAtUTC: now,
		}
		c.mem[d] = rec
		c.dirty[d] = rec
	}
	delete(c.deleted, d)
	c.memMu.Unlock()
	return nil
}

// RecordHit increments the hit counter and last-seen timestamp for an already-cached route
// WITHOUT extending ExpiresAtUTC or overwriting LastReason, so automatic escalations expire
// cleanly on schedule and periodically re-verify whether Direct works again.
func (c *RouteCache) RecordHit(domain string) {
	d := dns.NormalizeDomain(domain)
	if d == "" {
		return
	}
	now := time.Now().UTC()
	c.memMu.Lock()
	if existing, ok := c.mem[d]; ok {
		existing.Hits++
		existing.UpdatedAtUTC = now
		c.mem[d] = existing
		c.dirty[d] = existing
	}
	c.memMu.Unlock()
}

// SetOverride applies a 1-click user override (e.g., "Site blocked VPN?" -> Direct).
// Passing RouteAuto removes any pin so the Smart Router resumes automatic routing.
func (c *RouteCache) SetOverride(domain string, route RouteDecision) error {
	d := dns.NormalizeDomain(domain)
	if d == "" {
		return errors.New("domain cannot be empty")
	}
	switch route {
	case RouteAuto, RouteDirect, RouteDpiBypass, RouteAnycastTunnel:
	default:
		return fmt.Errorf("invalid override route: %q", route)
	}

	now := time.Now().UTC()
	neverExpire := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

	c.memMu.Lock()
	if route == RouteAuto {
		delete(c.mem, d)
		delete(c.dirty, d)
		delete(c.deleted, d)
	} else {
		hits := int64(1)
		if prev, ok := c.mem[d]; ok && prev.Hits > 0 {
			hits = prev.Hits
		}
		c.mem[d] = DomainRecord{
			Domain:       d,
			Route:        route,
			Pinned:       true,
			Hits:         hits,
			LastReason:   "user-override",
			ExpiresAtUTC: neverExpire,
			UpdatedAtUTC: now,
		}
		delete(c.dirty, d)
		delete(c.deleted, d)
	}
	c.memMu.Unlock()

	c.dbMu.Lock()
	defer c.dbMu.Unlock()
	if c.db == nil {
		return errors.New("route cache closed")
	}

	if route == RouteAuto {
		_, err := c.db.Exec(`DELETE FROM domain_routes WHERE domain = ?`, d)
		return err
	}

	_, err := c.db.Exec(`
INSERT INTO domain_routes (domain, route, pinned, hits, last_reason, expires_at_utc, updated_at_utc)
VALUES (?, ?, 1, 1, 'user-override', ?, ?)
ON CONFLICT(domain) DO UPDATE SET
	route = excluded.route,
	pinned = 1,
	last_reason = 'user-override',
	expires_at_utc = excluded.expires_at_utc,
	updated_at_utc = excluded.updated_at_utc
`, d, string(route), neverExpire.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	return err
}

// List returns the most recently updated domain records up to limit directly from RAM.
func (c *RouteCache) List(limit int) ([]DomainRecord, error) {
	if limit <= 0 {
		limit = 200
	}
	now := time.Now().UTC()
	c.memMu.RLock()
	out := make([]DomainRecord, 0, len(c.mem))
	for _, rec := range c.mem {
		if !rec.Pinned && !rec.ExpiresAtUTC.IsZero() && now.After(rec.ExpiresAtUTC) {
			continue
		}
		out = append(out, rec)
	}
	c.memMu.RUnlock()

	slices.SortFunc(out, func(a, b DomainRecord) int {
		if a.Pinned != b.Pinned {
			if a.Pinned {
				return -1
			}
			return 1
		}
		if a.UpdatedAtUTC.After(b.UpdatedAtUTC) {
			return -1
		}
		if b.UpdatedAtUTC.After(a.UpdatedAtUTC) {
			return 1
		}
		return strings.Compare(a.Domain, b.Domain)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// WipeAll deletes all cached and pinned domain routes (1-click Wipe Route Cache).
func (c *RouteCache) WipeAll() error {
	c.memMu.Lock()
	c.mem = make(map[string]DomainRecord, 256)
	c.dirty = make(map[string]DomainRecord, 64)
	c.deleted = make(map[string]struct{}, 16)
	c.memMu.Unlock()

	c.dbMu.Lock()
	defer c.dbMu.Unlock()
	if c.db == nil {
		return nil
	}
	_, err := c.db.Exec(`DELETE FROM domain_routes`)
	return err
}
