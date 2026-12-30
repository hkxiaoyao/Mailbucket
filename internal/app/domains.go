package app

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode"
)

const maxAddDomains = 200

func normalizeKey(k *Key, data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if raw, ok := fields["value"]; ok {
		var value string
		if json.Unmarshal(raw, &value) != nil || value == "" || fields["hash"] != nil {
			return errors.New("invalid key value")
		}
		k.Hash = hashOf(value)
		k.Algorithm = "sha256"
	}
	_, err := hex.DecodeString(k.Hash)
	if err != nil || len(k.Hash) != 64 || k.Algorithm != "sha256" || k.ID == "" || k.Quota < 0 || k.Version < 0 {
		return errors.New("invalid key hash or id")
	}
	k.Hash = strings.ToLower(k.Hash)
	if k.Version == 0 {
		k.Version = 1
	}
	for _, d := range k.Domains {
		if !validDomain(d) {
			return errors.New("invalid domain")
		}
	}
	return nil
}
func validKeyRequest(b map[string]any) bool {
	for _, k := range []string{"expires_days", "addressQuota"} {
		if v, ok := b[k]; ok {
			n, ok := v.(json.Number)
			i, e := n.Int64()
			if !ok || e != nil || i < 0 || i > 100000 {
				return false
			}
		}
	}
	if v, ok := b["domains"]; ok {
		var list []string
		switch x := v.(type) {
		case string:
			if x != "" {
				list = strings.Split(x, ",")
			}
		case []any:
			list = stringSlice(x)
			if len(x) != len(list) {
				return false
			}
		default:
			return false
		}
		for _, d := range list {
			if !validDomain(strings.ToLower(strings.TrimSpace(d))) {
				return false
			}
		}
	}
	return true
}

type proof struct {
	Value    string    `json:"value"`
	Verified time.Time `json:"verifiedAt,omitempty"`
	Created  time.Time `json:"createdAt,omitempty"`
}
type proofs struct {
	Domains map[string]proof `json:"domains"`
}

func (a *App) proofs() (proofs, error) {
	var p proofs
	e := readJSON(a.path("domain_verification.json"), &p)
	if p.Domains == nil {
		return p, errors.New("missing domains")
	}
	return p, e
}
func (a *App) verified(d string) bool {
	p, e := a.proofs()
	v := p.Domains[d]
	return e == nil && v.Value != "" && !v.Verified.IsZero() && !a.now().After(v.Verified.Add(24*time.Hour+time.Minute))
}

// purgeDomain removes every trace of a deleted domain and its subdomains so
// re-adding the domain cannot resurrect addresses, read state, or queued callbacks.
func (a *App) purgeDomain(d string) error {
	a.cycleMu.Lock()
	defer a.cycleMu.Unlock()
	a.accountMu.Lock()
	led, e := a.ledger()
	if e != nil {
		a.accountMu.Unlock()
		return e
	}
	removed := make([]string, 0)
	for addr := range led.Addresses {
		_, domain, _ := strings.Cut(addr, "@")
		if within(domain, d) {
			delete(led.Addresses, addr)
			delete(led.Deleting, addr)
			removed = append(removed, addr)
		}
	}
	for addr := range led.Deleting {
		_, domain, _ := strings.Cut(addr, "@")
		if within(domain, d) {
			delete(led.Deleting, addr)
		}
	}
	if len(removed) > 0 {
		if e = a.saveAddresses(led); e != nil {
			a.accountMu.Unlock()
			return e
		}
	}
	a.accountMu.Unlock()
	for _, addr := range removed {
		a.mu.Lock()
		delete(a.watched, addr)
		a.mu.Unlock()
		a.clearSeen(addr, "")
		a.deleteAddressMeta(addr)
	}
	q, e := a.readQueue()
	if e != nil {
		return e
	}
	changed := false
	for key, job := range q.Pending {
		_, domain, _ := strings.Cut(job.Address, "@")
		if within(domain, d) {
			delete(q.Pending, key)
			q.Confirmed[key] = true
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return a.saveQueue(q)
}
func (a *App) invalidateDomain(d string, remove bool) error {
	a.accountMu.Lock()
	defer a.accountMu.Unlock()
	t, e := a.tokenState()
	if e != nil {
		return e
	}
	for id, c := range t.Active {
		_, domain, _ := strings.Cut(c.Address, "@")
		if within(domain, d) {
			delete(t.Active, id)
		}
	}
	if e = a.saveTokens(t); e != nil {
		return e
	}
	if remove {
		p, e := a.proofs()
		if e != nil {
			return e
		}
		for name := range p.Domains {
			if within(name, d) {
				delete(p.Domains, name)
			}
		}
		return atomicWriteJSON(a.path("domain_verification.json"), p, 0600)
	}
	return nil
}
func (a *App) verifyDomain(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	meta, e := a.loadDomainMeta()
	if e != nil {
		unavailable(w)
		return
	}
	if !containsString(stringSlice(meta["domains"]), domain) {
		deny(w, 404)
		return
	}
	if strings.HasSuffix(r.Pattern, "/challenge") {
		var body map[string]any
		if err := decodeJSONBody(r.Body, &body); err != nil {
			problem(w, http.StatusBadRequest, "bad_request", "请求体 JSON 格式无效")
			return
		}
		cfSync, err := optionalBoolField(body, "cloudflare_sync", false)
		if err != nil {
			problem(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		cfAccountID := ""
		if v, ok := body["cloudflare_account_id"]; ok && v != nil {
			s, ok := v.(string)
			if !ok {
				problem(w, http.StatusBadRequest, "bad_request", "cloudflare_account_id 必须是字符串")
				return
			}
			cfAccountID = strings.TrimSpace(s)
		}
		var cfAccounts []CloudflareAccount
		if cfSync {
			cfAccounts, err = a.resolveCloudflareAccounts(cfAccountID)
			if err != nil {
				if errors.Is(err, errCloudflareDecrypt) {
					problem(w, http.StatusConflict, "cloudflare_decrypt_failed", err.Error())
				} else if cfAccountID != "" {
					problem(w, http.StatusBadRequest, "bad_cloudflare_account", err.Error())
				} else {
					unavailable(w)
				}
				return
			}
		}
		p, e := a.proofs()
		if e != nil || a.fault("random") != nil || a.invalidateDomain(domain, false) != nil {
			unavailable(w)
			return
		}
		recordName := "_mailbucket." + domain
		value := "mailbucket-verification=" + randomHex(24)
		p.Domains[domain] = proof{Value: value, Created: a.now()}
		if atomicWriteJSON(a.path("domain_verification.json"), p, 0600) != nil {
			unavailable(w)
			return
		}
		data := map[string]any{"name": recordName, "value": value}
		if cfSync {
			data["cloudflare_txt"] = a.syncCloudflareTXT(r.Context(), domain, recordName, value, cfAccounts, cfAccountID != "")
		}
		writeJSON(w, 200, map[string]any{"ok": true, "data": data})
		return
	}
	status := a.verifyTXT(domain)
	if status != 200 {
		deny(w, status)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
func (a *App) verifyTXT(d string) int {
	p, e := a.proofs()
	if e != nil {
		return 503
	}
	v := p.Domains[d]
	if v.Value == "" || v.Verified.IsZero() && !a.now().Before(v.Created.Add(24*time.Hour)) {
		return 400
	}
	txt, e := a.txt("_mailbucket." + d)
	if e != nil {
		return 503
	}
	status := 200
	if !containsString(txt, v.Value) {
		if !v.Verified.IsZero() {
			if a.invalidateDomain(d, false) != nil {
				return 503
			}
			v = proof{}
			delete(p.Domains, d)
		}
		status = 400
	} else {
		v.Verified = a.now().UTC()
		p.Domains[d] = v
	}
	if atomicWriteJSON(a.path("domain_verification.json"), p, 0600) != nil {
		return 503
	}
	return status
}
func (a *App) renewProofs() {
	a.adminMu.Lock()
	defer a.adminMu.Unlock()
	p, e := a.proofs()
	if e != nil {
		return
	}
	for d, v := range p.Domains {
		if !v.Verified.IsZero() {
			a.verifyTXT(d)
		}
	}
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func normalizeAddDomain(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	s = strings.ToLower(s)
	s = strings.TrimSuffix(s, ".")
	s = strings.TrimPrefix(s, "*.")
	if !validDomain(s) {
		return "", false
	}
	if net.ParseIP(s) != nil {
		return "", false
	}
	if idx := strings.LastIndexByte(s, '.'); idx >= 0 && isAllDigits(s[idx+1:]) {
		return "", false
	}
	return s, true
}

func extractDomainInputs(body map[string]any) ([]string, error) {
	var raw []string
	if v, ok := body["domain"]; ok && v != nil {
		s, ok := v.(string)
		if !ok {
			return nil, errors.New("domain 必须是字符串")
		}
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			raw = append(raw, trimmed)
		}
	}
	if v, ok := body["domains"]; ok && v != nil {
		items, ok := v.([]any)
		if !ok {
			return nil, errors.New("domains 必须是字符串数组")
		}
		for _, item := range items {
			s, ok := item.(string)
			if !ok {
				return nil, errors.New("domains 元素必须是字符串")
			}
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				raw = append(raw, trimmed)
			}
		}
	}
	if v, ok := body["text"]; ok && v != nil {
		s, ok := v.(string)
		if !ok {
			return nil, errors.New("text 必须是字符串")
		}
		parts := strings.FieldsFunc(s, func(r rune) bool {
			return unicode.IsSpace(r) || r == ',' || r == '，'
		})
		for _, p := range parts {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				raw = append(raw, trimmed)
			}
		}
	}
	return raw, nil
}

func optionalBoolField(body map[string]any, key string, fallback bool) (bool, error) {
	v, ok := body[key]
	if !ok || v == nil {
		return fallback, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, errors.New(key + " 必须是布尔值")
	}
	return b, nil
}

func (a *App) apiDomainsAdd(w http.ResponseWriter, r *http.Request) {
	if !a.requireMaster(w, r, false) {
		return
	}
	var body map[string]any
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok": false, "success": false, "error": "请求体 JSON 格式无效", "errorCode": "bad_request", "invalid": []string{},
		})
		return
	}
	check, err := optionalBoolField(body, "check", true)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok": false, "success": false, "error": err.Error(), "errorCode": "bad_request", "invalid": []string{},
		})
		return
	}
	dnsSync, err := optionalBoolField(body, "dns_sync", true)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok": false, "success": false, "error": err.Error(), "errorCode": "bad_request", "invalid": []string{},
		})
		return
	}
	cfAccountID := ""
	if v, ok := body["cloudflare_account_id"]; ok && v != nil {
		s, ok := v.(string)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"ok": false, "success": false, "error": "cloudflare_account_id 必须是字符串", "errorCode": "bad_request", "invalid": []string{},
			})
			return
		}
		cfAccountID = strings.TrimSpace(s)
	}
	var cfAccounts []CloudflareAccount
	if dnsSync {
		cfAccounts, err = a.resolveCloudflareAccounts(cfAccountID)
		if err != nil {
			code := "bad_cloudflare_account"
			statusCode := http.StatusBadRequest
			if errors.Is(err, errCloudflareDecrypt) {
				code = "cloudflare_decrypt_failed"
				statusCode = http.StatusConflict
			} else if cfAccountID == "" {
				code = "unavailable"
				statusCode = http.StatusServiceUnavailable
			}
			writeJSON(w, statusCode, map[string]any{
				"ok": false, "success": false, "error": err.Error(), "errorCode": code, "invalid": []string{},
			})
			return
		}
	}
	rawInputs, err := extractDomainInputs(body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok": false, "success": false, "error": err.Error(), "errorCode": "bad_request", "invalid": []string{},
		})
		return
	}
	if len(rawInputs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok": false, "success": false, "error": "请输入至少一个域名", "errorCode": "missing_domain", "invalid": []string{},
		})
		return
	}
	if len(rawInputs) > maxAddDomains {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok": false, "success": false, "error": "单次最多添加 200 个域名", "errorCode": "too_many_domains", "invalid": []string{},
		})
		return
	}

	validDomains := make([]string, 0, len(rawInputs))
	invalidDomains := make([]string, 0)
	seenValid := map[string]struct{}{}
	seenInvalid := map[string]struct{}{}
	for _, raw := range rawInputs {
		normalized, ok := normalizeAddDomain(raw)
		if !ok {
			if _, dup := seenInvalid[raw]; !dup {
				seenInvalid[raw] = struct{}{}
				invalidDomains = append(invalidDomains, raw)
			}
			continue
		}
		if _, dup := seenValid[normalized]; !dup {
			seenValid[normalized] = struct{}{}
			validDomains = append(validDomains, normalized)
		}
	}
	if len(validDomains) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok": false, "success": false, "error": "没有有效域名", "errorCode": "invalid_domain", "invalid": invalidDomains,
		})
		return
	}

	meta, err := a.loadDomainMeta()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "domains unavailable"})
		return
	}
	all := stringSlice(meta["domains"])
	if all == nil {
		all = []string{}
	}
	allSet := stringSet(all)
	enabled := stringSet(stringSlice(meta["enabled"]))
	if _, exists := meta["enabled"]; !exists {
		enabled = stringSet(all)
	}
	suspended := stringSet(stringSlice(meta["suspended"]))

	added := make([]string, 0, len(validDomains))
	existing := make([]string, 0, len(validDomains))
	dirty := false
	for _, d := range validDomains {
		if hasString(allSet, d) {
			existing = append(existing, d)
			if !hasString(enabled, d) || hasString(suspended, d) {
				enabled[d] = struct{}{}
				delete(suspended, d)
				dirty = true
			}
		} else {
			added = append(added, d)
			all = append(all, d)
			allSet[d] = struct{}{}
			enabled[d] = struct{}{}
			delete(suspended, d)
			dirty = true
		}
	}
	if dirty {
		meta["domains"] = all
		meta["enabled"] = sortedStrings(enabled)
		if _, exists := meta["suspended"]; exists || len(suspended) > 0 {
			meta["suspended"] = sortedStrings(suspended)
		}
		if err := atomicWriteJSON(a.cfg.DomainsFile, meta, 0o600); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "保存域名失败"})
			return
		}
	}

	dnsRecords := buildManualDNSRecords(validDomains, a.mailHost())
	cfResults := make([]cloudflareDNSResult, 0)
	if dnsSync {
		cfResults = a.syncCloudflareDNS(r.Context(), validDomains, cfAccounts, cfAccountID != "")
	}
	if check {
		a.triggerHealthCheck()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"added":            added,
			"existing":         existing,
			"invalid":          invalidDomains,
			"domains":          all,
			"dns_records":      dnsRecords,
			"cloudflare_dns":   cfResults,
			"restart_required": false,
		},
	})
}
