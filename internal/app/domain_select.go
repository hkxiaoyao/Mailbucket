package app

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

const (
	domainStatsFileName     = "domain_stats.json"
	maxBlockedPlatforms     = 50
	maxObservedMessageCache = 10000
)

var platformNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

// DomainStats records persisted per-domain usage metrics.
type DomainStats struct {
	AccountsCreated  int64  `json:"accounts_created"`
	MessagesReceived int64  `json:"messages_received"`
	LastUsedAt       string `json:"last_used_at,omitempty"`
}

type domainStatsDocument struct {
	Stats map[string]DomainStats `json:"stats"`
}

func (a *App) domainStatsPath() string {
	return a.path(domainStatsFileName)
}

func (a *App) loadDomainStats() {
	a.domainStatsMu.Lock()
	defer a.domainStatsMu.Unlock()
	if a.domainStats == nil {
		a.domainStats = map[string]DomainStats{}
	}
	if a.domainObserved == nil {
		a.domainObserved = map[string]struct{}{}
	}
	var doc domainStatsDocument
	if err := readJSON(a.domainStatsPath(), &doc); err == nil && doc.Stats != nil {
		for d, st := range doc.Stats {
			a.domainStats[d] = st
		}
	}
}

func (a *App) saveDomainStatsLocked() error {
	cp := make(map[string]DomainStats, len(a.domainStats))
	for k, v := range a.domainStats {
		cp[k] = v
	}
	return atomicWriteJSON(a.domainStatsPath(), domainStatsDocument{Stats: cp}, 0o600)
}

func (a *App) resolveConfiguredRootDomain(addrOrDomain string) string {
	d := strings.ToLower(strings.TrimSpace(addrOrDomain))
	if _, dom, ok := strings.Cut(d, "@"); ok {
		d = dom
	}
	if d == "" {
		return ""
	}
	meta, err := a.loadDomainMeta()
	if err != nil {
		return d
	}
	root := ""
	for _, configured := range stringSlice(meta["domains"]) {
		if len(configured) > len(root) && within(d, configured) {
			root = configured
		}
	}
	if root != "" {
		return root
	}
	return d
}

func (a *App) recordDomainAccountCreated(addrOrDomain string) {
	root := a.resolveConfiguredRootDomain(addrOrDomain)
	if root == "" {
		return
	}
	now := a.now().UTC().Format(time.RFC3339)
	a.domainStatsMu.Lock()
	if a.domainStats == nil {
		a.domainStats = map[string]DomainStats{}
	}
	st := a.domainStats[root]
	st.AccountsCreated++
	st.LastUsedAt = now
	a.domainStats[root] = st
	_ = a.saveDomainStatsLocked()
	a.domainStatsMu.Unlock()
}

func (a *App) recordDomainMessageReceived(address, messageID string) {
	address = canonical(address)
	if address == "" || messageID == "" {
		return
	}
	key := address + "\x00" + messageID
	a.domainStatsMu.Lock()
	if a.domainObserved == nil {
		a.domainObserved = map[string]struct{}{}
	}
	if _, seen := a.domainObserved[key]; seen {
		a.domainStatsMu.Unlock()
		return
	}
	if len(a.domainObserved) >= maxObservedMessageCache {
		a.domainObserved = map[string]struct{}{}
	}
	a.domainObserved[key] = struct{}{}
	a.domainStatsMu.Unlock()

	root := a.resolveConfiguredRootDomain(address)
	if root == "" {
		return
	}
	now := a.now().UTC().Format(time.RFC3339)
	a.domainStatsMu.Lock()
	if a.domainStats == nil {
		a.domainStats = map[string]DomainStats{}
	}
	st := a.domainStats[root]
	st.MessagesReceived++
	st.LastUsedAt = now
	a.domainStats[root] = st
	_ = a.saveDomainStatsLocked()
	a.domainStatsMu.Unlock()
}

func (a *App) deleteDomainStats(domain string) {
	a.domainStatsMu.Lock()
	defer a.domainStatsMu.Unlock()
	if a.domainStats == nil {
		return
	}
	changed := false
	for k := range a.domainStats {
		if within(k, domain) {
			delete(a.domainStats, k)
			changed = true
		}
	}
	if changed {
		_ = a.saveDomainStatsLocked()
	}
}

func (a *App) domainStatsSnapshot() map[string]DomainStats {
	a.domainStatsMu.Lock()
	defer a.domainStatsMu.Unlock()
	out := make(map[string]DomainStats, len(a.domainStats))
	for k, v := range a.domainStats {
		out[k] = v
	}
	return out
}

func normalizePlatformName(raw string) (string, bool) {
	p := strings.ToLower(strings.TrimSpace(raw))
	if !platformNameRE.MatchString(p) {
		return "", false
	}
	return p, true
}

func parseBlockedPlatforms(v any) ([]string, error) {
	if v == nil {
		return []string{}, nil
	}
	var raw []string
	switch x := v.(type) {
	case string:
		for _, part := range strings.FieldsFunc(x, func(r rune) bool {
			return r == ',' || r == '，' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
		}) {
			if p := strings.TrimSpace(part); p != "" {
				raw = append(raw, p)
			}
		}
	case []any:
		for _, item := range x {
			s, ok := item.(string)
			if !ok {
				return nil, errors.New("blocked_platforms 元素必须是字符串")
			}
			if p := strings.TrimSpace(s); p != "" {
				raw = append(raw, p)
			}
		}
	case []string:
		for _, s := range x {
			if p := strings.TrimSpace(s); p != "" {
				raw = append(raw, p)
			}
		}
	default:
		return nil, errors.New("blocked_platforms 必须是字符串数组")
	}
	out := make([]string, 0, len(raw))
	seen := map[string]struct{}{}
	for _, item := range raw {
		p, ok := normalizePlatformName(item)
		if !ok {
			return nil, errors.New("无效的平台标识: " + item)
		}
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	if len(out) > maxBlockedPlatforms {
		return nil, errors.New("单域名最多标记 50 个平台")
	}
	sort.Strings(out)
	return out, nil
}

func blockedPlatformsMap(meta map[string]any) map[string][]string {
	out := map[string][]string{}
	raw, ok := meta["blocked_platforms"].(map[string]any)
	if !ok {
		return out
	}
	for domain, val := range raw {
		list, err := parseBlockedPlatforms(val)
		if err == nil && len(list) > 0 {
			out[domain] = list
		}
	}
	return out
}

func saveBlockedPlatformsMap(meta map[string]any, m map[string][]string) {
	clean := map[string][]string{}
	for d, ps := range m {
		if len(ps) > 0 {
			clean[d] = ps
		}
	}
	if len(clean) == 0 {
		delete(meta, "blocked_platforms")
	} else {
		meta["blocked_platforms"] = clean
	}
}

func cryptoRandInt(n int) int {
	if n <= 1 {
		return 0
	}
	var buf [8]byte
	_, _ = rand.Read(buf[:])
	return int(binary.BigEndian.Uint64(buf[:]) % uint64(n))
}

func (a *App) selectDomain(meta map[string]any, active []string, health map[string]map[string]any, wildcard bool, platform, strategy string) (string, int, string, string) {
	if strategy == "" {
		strategy = "least_used"
	}
	switch strategy {
	case "least_used", "round_robin", "random":
	default:
		return "", 0, "bad_strategy", "unsupported selection strategy"
	}
	pool := active
	if wildcard {
		wildPool := make([]string, 0, len(active))
		for _, d := range active {
			if boolAny(health[d]["wild_ok"]) {
				wildPool = append(wildPool, d)
			}
		}
		pool = wildPool
	}
	if len(pool) == 0 {
		return "", 0, "no_domains", "no domains"
	}
	blocked := blockedPlatformsMap(meta)
	candidates := make([]string, 0, len(pool))
	for _, d := range pool {
		if platform != "" && containsString(blocked[d], platform) {
			continue
		}
		candidates = append(candidates, d)
	}
	if len(candidates) == 0 {
		return "", 0, "no_available_domain_for_platform", "no available domain for platform " + platform
	}

	var chosen string
	switch strategy {
	case "random":
		chosen = candidates[cryptoRandInt(len(candidates))]
	case "round_robin":
		idx := int((atomic.AddUint64(&a.rrCounter, 1) - 1) % uint64(len(candidates)))
		chosen = candidates[idx]
	default: // least_used
		stats := a.domainStatsSnapshot()
		chosen = candidates[0]
		best := stats[chosen]
		for _, d := range candidates[1:] {
			cur := stats[d]
			if cur.AccountsCreated < best.AccountsCreated ||
				(cur.AccountsCreated == best.AccountsCreated && cur.LastUsedAt < best.LastUsedAt) {
				chosen = d
				best = cur
			}
		}
	}
	return chosen, len(candidates), "", ""
}

func (a *App) apiDomainPlatforms(w http.ResponseWriter, r *http.Request) {
	if !a.requireMaster(w, r, false) {
		return
	}
	var body map[string]any
	if err := decodeJSONBody(r.Body, &body); err != nil {
		problem(w, http.StatusBadRequest, "bad_request", "请求体 JSON 格式无效")
		return
	}
	domain := strings.ToLower(strings.TrimSpace(text(body["domain"])))
	if !validDomain(domain) {
		problem(w, http.StatusBadRequest, "bad_domain", "无效域名")
		return
	}
	if _, ok := body["blocked_platforms"]; !ok {
		problem(w, http.StatusBadRequest, "bad_request", "缺少 blocked_platforms 参数")
		return
	}
	platforms, err := parseBlockedPlatforms(body["blocked_platforms"])
	if err != nil {
		problem(w, http.StatusBadRequest, "bad_platform", err.Error())
		return
	}
	meta, err := a.loadDomainMeta()
	if err != nil {
		unavailable(w)
		return
	}
	if !containsString(stringSlice(meta["domains"]), domain) {
		problem(w, http.StatusNotFound, "not_found", "域名不在列表中: "+domain)
		return
	}
	bp := blockedPlatformsMap(meta)
	if len(platforms) == 0 {
		delete(bp, domain)
	} else {
		bp[domain] = platforms
	}
	saveBlockedPlatformsMap(meta, bp)
	if err := atomicWriteJSON(a.cfg.DomainsFile, meta, 0o600); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "保存域名平台标记失败"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"domain":            domain,
			"blocked_platforms": platforms,
		},
	})
}
