package app

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	addressMetaFileName = "address_meta.json"
	maxAddressLabelLen  = 100
	maxAddressTags      = 10
	maxAddressTagLen    = 24
	maxAddressExpiresIn = 365 * 86400
	maxBatchAccounts    = 100
)

// AddressMeta stores per-address retention policy, label, and tags.
type AddressMeta struct {
	Address     string   `json:"address"`
	Label       string   `json:"label,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	ExpiresAt   string   `json:"expires_at,omitempty"`
	NeverExpire bool     `json:"never_expire,omitempty"`
	UpdatedAt   string   `json:"updated_at,omitempty"`
}

type addressMetaDocument struct {
	Items map[string]AddressMeta `json:"items"`
}

func (a *App) addressMetaPath() string {
	return a.path(addressMetaFileName)
}

func (a *App) loadAddressMetaDocLocked() (addressMetaDocument, error) {
	var doc addressMetaDocument
	err := readJSON(a.addressMetaPath(), &doc)
	if os.IsNotExist(err) {
		return addressMetaDocument{Items: map[string]AddressMeta{}}, nil
	}
	if err != nil {
		return addressMetaDocument{}, err
	}
	if doc.Items == nil {
		doc.Items = map[string]AddressMeta{}
	}
	return doc, nil
}

func (a *App) saveAddressMetaDocLocked(doc addressMetaDocument) error {
	if doc.Items == nil {
		doc.Items = map[string]AddressMeta{}
	}
	return atomicWriteJSON(a.addressMetaPath(), doc, 0o600)
}

func (a *App) getAddressMeta(address string) (AddressMeta, bool) {
	address = canonical(address)
	if address == "" {
		return AddressMeta{}, false
	}
	a.addrMetaMu.Lock()
	defer a.addrMetaMu.Unlock()
	doc, err := a.loadAddressMetaDocLocked()
	if err != nil {
		return AddressMeta{}, false
	}
	m, ok := doc.Items[address]
	return m, ok
}

func (a *App) setAddressMeta(meta AddressMeta) error {
	meta.Address = canonical(meta.Address)
	if meta.Address == "" {
		return errors.New("invalid address")
	}
	meta.UpdatedAt = a.now().UTC().Format(time.RFC3339Nano)
	a.addrMetaMu.Lock()
	defer a.addrMetaMu.Unlock()
	doc, err := a.loadAddressMetaDocLocked()
	if err != nil {
		return err
	}
	doc.Items[meta.Address] = meta
	return a.saveAddressMetaDocLocked(doc)
}

func (a *App) deleteAddressMeta(address string) {
	address = canonical(address)
	if address == "" {
		return
	}
	a.addrMetaMu.Lock()
	defer a.addrMetaMu.Unlock()
	doc, err := a.loadAddressMetaDocLocked()
	if err != nil {
		return
	}
	if _, ok := doc.Items[address]; ok {
		delete(doc.Items, address)
		_ = a.saveAddressMetaDocLocked(doc)
	}
}

func (a *App) neverExpireAddressSet() map[string]bool {
	out := map[string]bool{}
	a.addrMetaMu.Lock()
	doc, err := a.loadAddressMetaDocLocked()
	a.addrMetaMu.Unlock()
	if err == nil {
		for addr, m := range doc.Items {
			if m.NeverExpire {
				out[addr] = true
			}
		}
	}
	return out
}

func parseAddressLabel(v any) (string, error) {
	if v == nil {
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", errors.New("label must be a string")
	}
	s = strings.TrimSpace(s)
	if len([]rune(s)) > maxAddressLabelLen {
		return "", errors.New("label exceeds max length of 100")
	}
	return s, nil
}

func parseAddressTags(v any) ([]string, error) {
	if v == nil {
		return nil, nil
	}
	var raw []string
	switch x := v.(type) {
	case []any:
		for _, item := range x {
			s, ok := item.(string)
			if !ok {
				return nil, errors.New("tags items must be strings")
			}
			raw = append(raw, s)
		}
	case []string:
		raw = append(raw, x...)
	default:
		return nil, errors.New("tags must be an array of strings")
	}
	if len(raw) > maxAddressTags {
		return nil, errors.New("too many tags (max 10)")
	}
	out := make([]string, 0, len(raw))
	seen := map[string]struct{}{}
	for _, item := range raw {
		tag := strings.TrimSpace(item)
		if tag == "" {
			return nil, errors.New("tag cannot be empty")
		}
		if len([]rune(tag)) > maxAddressTagLen {
			return nil, errors.New("tag exceeds max length of 24")
		}
		lower := strings.ToLower(tag)
		if _, dup := seen[lower]; !dup {
			seen[lower] = struct{}{}
			out = append(out, tag)
		}
	}
	return out, nil
}

func parseAddressExpiresIn(v any, now time.Time) (neverExpire bool, expiresAt string, hasPolicy bool, err error) {
	if v == nil {
		return false, "", false, nil
	}
	var sec int64
	switch x := v.(type) {
	case json.Number:
		sec, err = x.Int64()
		if err != nil {
			return false, "", false, errors.New("expires_in must be an integer")
		}
	case float64:
		if x != float64(int64(x)) {
			return false, "", false, errors.New("expires_in must be an integer")
		}
		sec = int64(x)
	case int:
		sec = int64(x)
	case int64:
		sec = x
	default:
		return false, "", false, errors.New("expires_in must be an integer")
	}
	if sec < -1 || sec > maxAddressExpiresIn {
		return false, "", false, errors.New("expires_in out of range")
	}
	if sec == 0 || sec == -1 {
		return true, "", true, nil
	}
	return false, now.Add(time.Duration(sec) * time.Second).UTC().Format(time.RFC3339), true, nil
}

// RunAddressExpiryCycleForTest runs address-level expiration cleanup synchronously in tests.
func (a *App) RunAddressExpiryCycleForTest() int {
	return a.purgeExpiredAddresses()
}

func (a *App) purgeExpiredAddresses() int {
	a.addrMetaMu.Lock()
	doc, err := a.loadAddressMetaDocLocked()
	a.addrMetaMu.Unlock()
	if err != nil || len(doc.Items) == 0 {
		return 0
	}
	now := a.now().UTC()
	var expired []string
	for addr, m := range doc.Items {
		if m.NeverExpire || m.ExpiresAt == "" {
			continue
		}
		exp, parseErr := time.Parse(time.RFC3339, m.ExpiresAt)
		if parseErr != nil {
			continue
		}
		if !now.Before(exp) {
			expired = append(expired, addr)
		}
	}
	if len(expired) == 0 {
		return 0
	}
	cleaned := 0
	for _, addr := range expired {
		a.cycleMu.Lock()
		a.accountMu.Lock()
		d, ledErr := a.ledger()
		if ledErr == nil {
			_ = a.deleteUpstream(addr, "")
			if finishErr := a.finishDelete(d, addr); finishErr == nil {
				cleaned++
			}
		}
		a.accountMu.Unlock()
		a.cycleMu.Unlock()
		a.deleteAddressMeta(addr)
	}
	return cleaned
}

func (a *App) syncMailboxHistoryMeta(address string, meta AddressMeta) {
	a.historyMu.Lock()
	defer a.historyMu.Unlock()
	doc, err := a.loadMailboxHistoryLocked()
	if err != nil {
		return
	}
	changed := false
	for i := range doc.Entries {
		if doc.Entries[i].Address == address {
			doc.Entries[i].Label = meta.Label
			doc.Entries[i].Tags = append([]string(nil), meta.Tags...)
			doc.Entries[i].ExpiresAt = meta.ExpiresAt
			doc.Entries[i].NeverExpire = meta.NeverExpire
			doc.Entries[i].UpdatedAt = historyTimestamp()
			changed = true
			break
		}
	}
	if changed {
		_ = atomicWriteJSON(a.cfg.MailboxHistoryFile, doc, 0o600)
	}
}

type accountCreateError struct {
	status  int
	code    string
	message string
}

func (a *App) createSingleAccount(r *http.Request, ctx authContext, meta map[string]any, b map[string]any, wildcardEndpoint bool) (map[string]any, *accountCreateError) {
	if b == nil {
		b = map[string]any{}
	}
	now := a.now().UTC()
	ttl := int64(3600)
	if v, ok := b["ttlSeconds"]; ok {
		n, ok := v.(json.Number)
		var err error
		ttl, err = n.Int64()
		if !ok || err != nil || ttl <= 0 || ttl > 86400 {
			return nil, &accountCreateError{http.StatusBadRequest, "bad_request", "Bad Request"}
		}
	}
	label, err := parseAddressLabel(b["label"])
	if err != nil {
		return nil, &accountCreateError{http.StatusBadRequest, "bad_label", err.Error()}
	}
	tags, err := parseAddressTags(b["tags"])
	if err != nil {
		return nil, &accountCreateError{http.StatusBadRequest, "bad_tags", err.Error()}
	}
	neverExpire, addrExpiresAt, hasRetention, err := parseAddressExpiresIn(b["expires_in"], now)
	if err != nil {
		return nil, &accountCreateError{http.StatusBadRequest, "bad_expires_in", err.Error()}
	}

	c := claims{V: 1, Version: 1, Iat: now.Unix(), Exp: now.Unix() + ttl, Issuer: ctx.actor(), Scopes: []string{"read"}}
	if v, ok := b["scopes"]; ok {
		xs, yes := v.([]any)
		c.Scopes = stringSlice(v)
		if !yes || len(xs) != len(c.Scopes) {
			return nil, &accountCreateError{http.StatusBadRequest, "bad_request", "Bad Request"}
		}
	}
	if !ctx.master {
		c.Version = ctx.item.Version
		if end := ctx.item.ExpiresAt; end != nil && int64(*end) < c.Exp {
			c.Exp = int64(*end)
		}
	}
	lower := func(k string) string { return strings.ToLower(text(b[k])) }
	l, d, sub := lower("localPart"), lower("domain"), lower("subdomain")
	platformRaw := ""
	if v, ok := b["platform"]; ok && v != nil {
		s, ok := v.(string)
		if !ok {
			return nil, &accountCreateError{http.StatusBadRequest, "bad_platform", "invalid platform"}
		}
		platformRaw = strings.TrimSpace(s)
	}
	platform := ""
	if platformRaw != "" {
		var ok bool
		platform, ok = normalizePlatformName(platformRaw)
		if !ok {
			return nil, &accountCreateError{http.StatusBadRequest, "bad_platform", "invalid platform"}
		}
	}
	strategy := ""
	if v, ok := b["strategy"]; ok && v != nil {
		s, ok := v.(string)
		if !ok {
			return nil, &accountCreateError{http.StatusBadRequest, "bad_strategy", "invalid strategy"}
		}
		strategy = strings.ToLower(strings.TrimSpace(s))
		if strategy != "" && strategy != "least_used" && strategy != "round_robin" && strategy != "random" {
			return nil, &accountCreateError{http.StatusBadRequest, "bad_strategy", "invalid strategy"}
		}
	}
	if sub != "" && lower("subdomainLabel") != "" && sub != lower("subdomainLabel") {
		return nil, &accountCreateError{http.StatusBadRequest, "bad_request", "Bad Request"}
	}
	if sub == "" {
		sub = lower("subdomainLabel")
	}
	legacy := lower("address")
	if legacy != "" {
		part, domain, full := strings.Cut(legacy, "@")
		if l != "" && l != part || full && (canonical(legacy) == "" || d != "" && domain != d || sub != "") {
			return nil, &accountCreateError{http.StatusBadRequest, "bad_request", "Bad Request"}
		}
		if full && wildcardEndpoint {
			return nil, &accountCreateError{http.StatusBadRequest, "bad_request", "Bad Request"}
		}
		l = part
		if full {
			d = domain
		}
	}
	selection := map[string]any{"strategy": "explicit", "candidates": 1}
	if platform != "" {
		selection["platform"] = platform
	}
	if d == "" {
		active, health, err := a.activeDomains()
		if err != nil {
			return nil, &accountCreateError{http.StatusServiceUnavailable, "unavailable", "state unavailable"}
		}
		active = filterDomains(active, ctx.item)
		wantWild := sub != "" || wildcardEndpoint
		effStrategy := strategy
		if effStrategy == "" {
			effStrategy = "least_used"
		}
		picked, candidates, errCode, errMsg := a.selectDomain(meta, active, health, wantWild, platform, effStrategy)
		if errCode != "" {
			return nil, &accountCreateError{http.StatusBadRequest, errCode, errMsg}
		}
		d = picked
		selection = map[string]any{
			"strategy":        effStrategy,
			"candidates":      candidates,
			"selected_domain": picked,
		}
		if platform != "" {
			selection["platform"] = platform
		}
	} else {
		selection["selected_domain"] = d
	}
	if l == "" {
		l = randomString(10)
	}
	if !localPartRE.MatchString(l) {
		return nil, &accountCreateError{http.StatusBadRequest, "bad_local", "invalid localPart"}
	}
	if sub == "" && wildcardEndpoint {
		sub = randomString(6)
	}
	mode := "fixed"
	if sub != "" {
		if !labelsValid(sub) {
			return nil, &accountCreateError{http.StatusBadRequest, "bad_subdomain", "invalid subdomain"}
		}
		d = sub + "." + d
		mode = "wildcard"
	}
	c.Address = canonical(l + "@" + d)
	c.JTI = randomHex(16)
	if !c.valid(now.Unix()) {
		return nil, &accountCreateError{http.StatusBadRequest, "bad_request", "Bad Request"}
	}
	if q := r.URL.Query().Get("address"); q != "" && q != c.Address {
		return nil, &accountCreateError{http.StatusBadRequest, "bad_request", "Bad Request"}
	}

	data, regErr := a.registerResult(r, c.Address, &c)
	if regErr != nil {
		return nil, regErr
	}
	a.bumpStat("v1_accounts_created", 1)
	a.recordDomainAccountCreated(c.Address)
	_ = a.recordMailboxHistory(c.Address, "api")

	if hasRetention || label != "" || len(tags) > 0 {
		addrMeta := AddressMeta{
			Address:     c.Address,
			Label:       label,
			Tags:        tags,
			ExpiresAt:   addrExpiresAt,
			NeverExpire: neverExpire,
		}
		if err := a.setAddressMeta(addrMeta); err != nil {
			return nil, &accountCreateError{http.StatusServiceUnavailable, "unavailable", "state unavailable"}
		}
		a.syncMailboxHistoryMeta(c.Address, addrMeta)
	}

	data["mode"] = mode
	data["domain"] = d
	data["subdomain"] = sub
	data["selection"] = selection
	data["label"] = label
	if tags == nil {
		data["tags"] = []string{}
	} else {
		data["tags"] = tags
	}
	data["never_expire"] = neverExpire
	if addrExpiresAt != "" {
		data["address_expires_at"] = addrExpiresAt
	}
	data["inboxType"] = "temp"
	data["source"] = "api"
	data["isActive"] = true
	data["createdAt"] = now.Format(time.RFC3339Nano)
	return data, nil
}

func (a *App) registerResult(r *http.Request, addr string, c *claims) (map[string]any, *accountCreateError) {
	ctx := a.authenticate(r)
	a.accountMu.Lock()
	defer a.accountMu.Unlock()
	if addr == "" {
		return nil, &accountCreateError{http.StatusBadRequest, "bad_request", "Bad Request"}
	}
	if ctx.mode == authKey {
		fresh := a.byHash(ctx.fingerprint)
		if fresh.mode != authKey || fresh.item.Version != ctx.item.Version {
			return nil, &accountCreateError{http.StatusUnauthorized, "unauthorized", "Unauthorized"}
		}
		ctx.item = fresh.item
	}
	if !a.allowed(ctx.item, addr) {
		if ctx.master {
			return nil, &accountCreateError{http.StatusBadRequest, "bad_domain", "domain unavailable"}
		}
		return nil, &accountCreateError{http.StatusForbidden, "forbidden", "Forbidden"}
	}
	d, e := a.ledger()
	if e != nil || d.Deleting[addr] {
		return nil, &accountCreateError{http.StatusServiceUnavailable, "unavailable", "state unavailable"}
	}
	id := ctx.actor()
	if ctx.mode == authTemp {
		id = ctx.claims.Issuer
	}
	holders := d.Addresses[addr]
	if !holders[id] {
		count := 0
		for _, h := range d.Addresses {
			if h[id] {
				count++
			}
		}
		if holders == nil && len(d.Addresses) >= a.quota || ctx.item.Quota > 0 && count >= ctx.item.Quota {
			a.requestAudit(r, "quota.reject", "failure", 429)
			return nil, &accountCreateError{http.StatusTooManyRequests, "quota_exceeded", "release an active address first"}
		}
		if holders == nil {
			holders = map[string]bool{}
			d.Addresses[addr] = holders
		}
		holders[id] = true
		if a.fault("addresses.write") != nil || a.fault("watch.write") != nil || a.saveAddresses(d) != nil {
			return nil, &accountCreateError{http.StatusServiceUnavailable, "unavailable", "state unavailable"}
		}
	} else {
		holders = nil
	}
	var result map[string]any
	if c != nil {
		t, err := a.tokenState()
		if err == nil {
			result, err = a.issue(t, *c)
		}
		if err != nil {
			if holders != nil {
				delete(holders, id)
				if len(holders) == 0 {
					delete(d.Addresses, addr)
				}
				_ = a.saveAddresses(d)
			}
			return nil, &accountCreateError{http.StatusServiceUnavailable, "unavailable", "state unavailable"}
		}
	}
	a.mu.Lock()
	a.watched[addr] = true
	a.mu.Unlock()
	return result, nil
}

func (a *App) v1CreateAccountBatch(w http.ResponseWriter, r *http.Request) {
	ctx := a.authenticate(r)
	meta, err := a.loadDomainMeta()
	if err != nil {
		unavailable(w)
		return
	}
	var body map[string]any
	if err := decodeJSONBody(r.Body, &body); err != nil {
		v1Error(w, http.StatusBadRequest, "invalid JSON body", "bad_request")
		return
	}
	rawItems, ok := body["items"].([]any)
	if !ok {
		rawItems, ok = body["accounts"].([]any)
	}
	if !ok || len(rawItems) == 0 {
		v1Error(w, http.StatusBadRequest, "items array required", "missing_items")
		return
	}
	if len(rawItems) > maxBatchAccounts {
		v1Error(w, http.StatusBadRequest, "max 100 items per batch", "too_many_items")
		return
	}
	results := make([]map[string]any, 0, len(rawItems))
	created := 0
	failed := 0
	for idx, raw := range rawItems {
		item, isObj := raw.(map[string]any)
		if !isObj {
			failed++
			results = append(results, map[string]any{
				"index": idx, "ok": false, "error": "item must be an object", "errorCode": "bad_request",
			})
			continue
		}
		data, createErr := a.createSingleAccount(r, ctx, meta, item, false)
		if createErr != nil {
			failed++
			results = append(results, map[string]any{
				"index": idx, "ok": false, "error": createErr.message, "errorCode": createErr.code,
			})
			continue
		}
		created++
		results = append(results, map[string]any{
			"index": idx, "ok": true, "data": data,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data": map[string]any{
			"total":   len(rawItems),
			"created": created,
			"failed":  failed,
			"results": results,
		},
	})
}
