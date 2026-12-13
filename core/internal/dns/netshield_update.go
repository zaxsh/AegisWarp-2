package dns

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// FilterFeed describes a user-triggered open-source NetShield blocklist feed.
type FilterFeed struct {
	ID             string
	Name           string
	URL            string
	Category       Category
	ExpectedSHA256 string // Optional pinned hash
}

// DefaultPublicFeeds returns high-quality, low-false-positive open-source community filter feeds
// used when the user clicks "Update Blocklists" (POST /v1/netshield/update) or runs CLI update.
func DefaultPublicFeeds() []FilterFeed {
	return []FilterFeed{
		{
			ID:       "urlhaus-malware",
			Name:     "URLHaus Malware Domains",
			URL:      "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts-online.txt",
			Category: CategoryMalwareAndPhishing,
		},
		{
			ID:       "hagezi-multi-pro",
			Name:     "HaGeZi Multi PRO (Ads, Trackers & Telemetry)",
			URL:      "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt",
			Category: CategoryAdvertisement,
		},
		{
			ID:       "adguard-dns-filter",
			Name:     "AdGuard DNS Filter (Global Ads & App SDKs)",
			URL:      "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
			Category: CategoryAdvertisement,
		},
		{
			ID:       "stevenblack-hosts",
			Name:     "StevenBlack Unified Hosts (Adware + Malware)",
			URL:      "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
			Category: CategoryAdvertisement,
		},
	}
}

type UpdateResult struct {
	FeedsSucceeded int      `json:"feeds_succeeded"`
	FeedsFailed    int      `json:"feeds_failed"`
	DomainsAdded   int      `json:"domains_added"`
	TotalDomains   int      `json:"total_domains"`
	Errors         []string `json:"errors,omitempty"`
}

// UpdateFromFeeds fetches configured filter lists over dialer and merges them into the Radix trie
// while strictly preserving Malware > Tracker > Advertisement > Adult category precedence.
func (n *NetShield) UpdateFromFeeds(ctx context.Context, feeds []FilterFeed, dialer DialContextFunc) UpdateResult {
	return n.UpdateFromFeedsCached(ctx, feeds, dialer, "")
}

// UpdateFromFeedsCached fetches configured filter lists over dialer, merges them into the trie,
// and persists verified feeds atomically under cacheDir so subsequent daemon restarts restore
// all 200,000+ domains instantly without any startup network requests.
func (n *NetShield) UpdateFromFeedsCached(ctx context.Context, feeds []FilterFeed, dialer DialContextFunc, cacheDir string) UpdateResult {
	if len(feeds) == 0 {
		feeds = DefaultPublicFeeds()
	}
	transport := &http.Transport{
		DialContext:         dialer,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   35 * time.Second,
	}

	if cacheDir != "" {
		_ = os.MkdirAll(cacheDir, 0o700)
	}

	type feedOutcome struct {
		feed FilterFeed
		idx  int
		raw  []byte
		err  error
	}

	outcomes := make([]feedOutcome, len(feeds))
	var wg sync.WaitGroup
	for i, feed := range feeds {
		wg.Add(1)
		go func(idx int, f FilterFeed) {
			defer wg.Done()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL, nil)
			if err != nil {
				outcomes[idx] = feedOutcome{feed: f, idx: idx, err: err}
				return
			}
			req.Header.Set("User-Agent", "AegisWarp-2/2.0")
			resp, err := client.Do(req)
			if err != nil {
				outcomes[idx] = feedOutcome{feed: f, idx: idx, err: err}
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				outcomes[idx] = feedOutcome{feed: f, idx: idx, err: fmt.Errorf("HTTP %d", resp.StatusCode)}
				return
			}
			raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 48*1024*1024))
			if readErr != nil {
				outcomes[idx] = feedOutcome{feed: f, idx: idx, err: readErr}
				return
			}
			if f.ExpectedSHA256 != "" {
				sum := sha256.Sum256(raw)
				actual := hex.EncodeToString(sum[:])
				if !strings.EqualFold(actual, strings.TrimSpace(f.ExpectedSHA256)) {
					outcomes[idx] = feedOutcome{feed: f, idx: idx, err: fmt.Errorf("SHA-256 mismatch")}
					return
				}
			}
			outcomes[idx] = feedOutcome{feed: f, idx: idx, raw: raw}
		}(i, feed)
	}
	wg.Wait()

	var res UpdateResult
	for _, out := range outcomes {
		if out.err != nil {
			res.FeedsFailed++
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", out.feed.Name, out.err))
			continue
		}
		added, loadErr := n.LoadList(bytes.NewReader(out.raw), out.feed.Category, "")
		if loadErr != nil {
			res.FeedsFailed++
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", out.feed.Name, loadErr))
			continue
		}
		if cacheDir != "" {
			slug := sanitizeFeedSlug(out.feed.ID, out.feed.Name, out.idx)
			dst := filepath.Join(cacheDir, slug+".list")
			header := fmt.Sprintf("# aegiswarp-category: %s\n", out.feed.Category.String())
			payload := append([]byte(header), out.raw...)
			tmp := dst + ".tmp"
			if wErr := os.WriteFile(tmp, payload, 0o600); wErr == nil {
				_ = os.Rename(tmp, dst)
			}
		}
		res.FeedsSucceeded++
		res.DomainsAdded += added
	}
	res.TotalDomains = n.Stats().DomainCount
	return res
}

// LoadCachedFeeds loads any previously persisted NetShield filter lists from cacheDir
// strictly from local disk (zero network activity).
func (n *NetShield) LoadCachedFeeds(cacheDir string) (filesLoaded int, domainsAdded int) {
	if cacheDir == "" {
		return 0, 0
	}
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return 0, 0
	}
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".list") {
			continue
		}
		fullPath := filepath.Join(cacheDir, ent.Name())
		f, err := os.Open(fullPath)
		if err != nil {
			continue
		}
		cat := CategoryAdvertisement
		br := bufio.NewReaderSize(f, 64*1024)
		firstLine, _ := br.Peek(128)
		if nl := bytes.IndexByte(firstLine, '\n'); nl > 0 {
			line := strings.TrimSpace(string(firstLine[:nl]))
			if strings.HasPrefix(line, "# aegiswarp-category:") {
				cat = ParseCategory(strings.TrimPrefix(line, "# aegiswarp-category:"))
			}
		}
		added, loadErr := n.LoadList(br, cat, "")
		_ = f.Close()
		if loadErr == nil {
			filesLoaded++
			domainsAdded += added
		}
	}
	return filesLoaded, domainsAdded
}

func sanitizeFeedSlug(id, name string, idx int) string {
	src := strings.TrimSpace(id)
	if src == "" {
		src = strings.TrimSpace(name)
	}
	var b strings.Builder
	for _, r := range strings.ToLower(src) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == ' ' {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return fmt.Sprintf("feed-%d", idx)
	}
	return b.String()
}
