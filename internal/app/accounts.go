package app

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
)

var labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func labelsValid(d string) bool {
	if len(d) > 253 {
		return false
	}
	for _, v := range strings.Split(d, ".") {
		if !labelRE.MatchString(v) {
			return false
		}
	}
	return true
}
func validDomain(d string) bool { return strings.Contains(d, ".") && labelsValid(d) }
func canonical(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	l, d, _ := strings.Cut(v, "@")
	if !localPartRE.MatchString(l) || !validDomain(d) || strings.HasPrefix(l, ".") || strings.HasSuffix(l, ".") || strings.Contains(l, "..") {
		return ""
	}
	return v
}
func within(d, root string) bool { return d == root || strings.HasSuffix(d, "."+root) }
func inScope(k Key, d string) bool {
	if k.Disabled {
		return false
	}
	if len(k.Domains) == 0 {
		return true
	}
	for _, root := range k.Domains {
		if within(d, root) {
			return true
		}
	}
	return false
}
func filterDomains(domains []string, k Key) []string {
	out := []string{}
	for _, d := range domains {
		if inScope(k, d) {
			out = append(out, d)
		}
	}
	return out
}
func (a *App) allowed(k Key, address string) bool {
	_, d, _ := strings.Cut(address, "@")
	if !inScope(k, d) {
		return false
	}
	meta, err := a.loadDomainMeta()
	if err != nil {
		return false
	}
	root := ""
	for _, v := range stringSlice(meta["domains"]) {
		if len(v) > len(root) && within(d, v) {
			root = v
		}
	}
	if root == "" {
		return false
	}
	active, health, err := a.activeDomains()
	if err != nil || !containsString(active, root) {
		return false
	}
	if d == root {
		return !boolAny(meta["reject_apex"])
	}
	levels := float64(strings.Count(d, ".") - strings.Count(root, "."))
	maxLevel := number(meta["max_level"])
	return boolAny(health[root]["wild_ok"]) && levels >= number(meta["min_level"]) && (maxLevel == 0 || levels <= maxLevel)
}

type claims struct {
	V       int      `json:"v"`
	Iat     int64    `json:"iat"`
	Exp     int64    `json:"exp"`
	Issuer  string   `json:"issuer"`
	Version int      `json:"issuerVersion"`
	Address string   `json:"address"`
	JTI     string   `json:"jti"`
	Scopes  []string `json:"scopes"`
}

func (c claims) expiry() string { return time.Unix(c.Exp, 0).UTC().Format(time.RFC3339) }
func (c claims) valid(now int64) bool {
	if c.V != 1 || c.Iat > now || now >= c.Exp || c.Exp-c.Iat > 86400 || c.Address == "" || canonical(c.Address) != c.Address || len(c.JTI) != 32 || c.Issuer == "" || c.Version < 1 || !containsString(c.Scopes, "read") {
		return false
	}
	for _, v := range c.Scopes {
		switch v {
		case "read", "seen", "watch", "delete_account", "delete_message":
		default:
			return false
		}
	}
	return true
}
func signature(key string, b []byte) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write(b)
	return hex.EncodeToString(mac.Sum(nil))
}

type registrations struct {
	Addresses map[string]map[string]bool `json:"addresses"`
	Deleting  map[string]bool            `json:"deleting"`
}
type tokens struct {
	Active map[string]claims `json:"active"`
}

func (a *App) ledger() (registrations, error) {
	var d registrations
	err := readJSON(a.path("addresses.json"), &d)
	if d.Addresses == nil || d.Deleting == nil {
		return d, errors.New("missing address state")
	}
	return d, err
}
func (a *App) tokenState() (tokens, error) {
	var d tokens
	if e := a.fault("revocation.read"); e != nil {
		return d, e
	}
	e := readJSON(a.path("revocations.json"), &d)
	if d.Active == nil {
		return d, errors.New("missing token state")
	}
	return d, e
}
func (a *App) saveTokens(t tokens) error {
	if e := a.fault("revocation.write"); e != nil {
		return e
	}
	now := a.now().Unix()
	for id, c := range t.Active {
		if c.Exp <= now {
			delete(t.Active, id)
		}
	}
	return atomicWriteJSON(a.path("revocations.json"), t, 0600)
}
func (a *App) parseTemp(s string) (authContext, error) {
	body, sig, ok := strings.Cut(strings.TrimPrefix(s, "tmp_"), ".")
	raw, e := base64.RawURLEncoding.Strict().DecodeString(body)
	var c claims
	master := a.masterKey()
	if master == "" || !ok || e != nil || !equal(signature(master, raw), sig) || strictJSON(raw, &c) != nil || !c.valid(a.now().Unix()) {
		return authContext{}, nil
	}
	a.accountMu.Lock()
	defer a.accountMu.Unlock()
	d, e := a.ledger()
	if e != nil {
		return authContext{}, e
	}
	t, e := a.tokenState()
	if e != nil {
		return authContext{}, e
	}
	stored, _ := json.Marshal(t.Active[c.JTI])
	if !equal(string(raw), string(stored)) || d.Deleting[c.Address] || !d.Addresses[c.Address][c.Issuer] {
		return authContext{}, nil
	}
	var k Key
	if c.Issuer != "master" {
		for _, item := range a.loadKeys() {
			if "key:"+item.ID == c.Issuer {
				k = item
				break
			}
		}
		if k.ID == "" || k.Version != c.Version || !a.liveKey(k) {
			return authContext{}, nil
		}
	}
	if !a.allowed(k, c.Address) {
		return authContext{}, nil
	}
	return authContext{mode: authTemp, address: c.Address, claims: c, item: k}, nil
}
func (a *App) issue(t tokens, c claims) (map[string]any, error) {
	key := a.masterKey()
	if key == "" || a.fault("random") != nil {
		return nil, errors.New("signer unavailable")
	}
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	t.Active[c.JTI] = c
	if err = a.saveTokens(t); err != nil {
		return nil, err
	}
	return map[string]any{"id": c.Address, "address": c.Address, "expiresAt": c.expiry(), "scopes": c.Scopes, "jti": c.JTI, "token": "tmp_" + base64.RawURLEncoding.EncodeToString(b) + "." + signature(key, b)}, nil
}
func (a *App) v1TokenRefresh(w http.ResponseWriter, r *http.Request) {
	ctx := a.authenticate(r)
	if ctx.mode != authTemp {
		deny(w, 401)
		return
	}
	var b map[string]any
	_ = decodeJSONBody(r.Body, &b)
	for k, v := range b {
		if k != "address" || canonical(text(v)) != ctx.address {
			deny(w, 403)
			return
		}
	}
	a.accountMu.Lock()
	defer a.accountMu.Unlock()
	t, e := a.tokenState()
	if e != nil {
		unavailable(w)
		return
	}
	c, ok := t.Active[ctx.claims.JTI]
	if !ok || !c.valid(a.now().Unix()) {
		deny(w, 401)
		return
	}
	delete(t.Active, c.JTI)
	c.Iat = a.now().Unix()
	c.JTI = randomHex(16)
	d, e := a.issue(t, c)
	if e != nil {
		unavailable(w)
		return
	}
	writeJSON(w, 200, map[string]any{"success": true, "data": d})
}
func (a *App) revoke(w http.ResponseWriter, r *http.Request) {
	ctx := a.authenticate(r)
	var b map[string]any
	_ = decodeJSONBody(r.Body, &b)
	id := text(b["jti"])
	if ctx.mode == authTemp {
		if id != "" && id != ctx.claims.JTI {
			deny(w, 403)
			return
		}
		id = ctx.claims.JTI
	} else if !ctx.master {
		deny(w, 403)
		return
	}
	a.accountMu.Lock()
	defer a.accountMu.Unlock()
	t, e := a.tokenState()
	if e != nil {
		unavailable(w)
		return
	}
	if _, ok := t.Active[id]; !ok {
		deny(w, 404)
		return
	}
	delete(t.Active, id)
	if a.saveTokens(t) != nil {
		unavailable(w)
		return
	}
	w.WriteHeader(204)
}
func (a *App) restoreAccounts() error {
	d, e := a.ledger()
	if e != nil {
		return e
	}
	for addr := range d.Deleting {
		if err := a.finishDelete(d, addr); err != nil {
			return err
		}
	}
	for addr := range d.Addresses {
		a.watched[addr] = true
	}
	return nil
}
func (a *App) saveAddresses(d registrations) error {
	return atomicWriteJSON(a.path("addresses.json"), d, 0600)
}
func (a *App) register(w http.ResponseWriter, r *http.Request, addr string, c *claims) (map[string]any, bool) {
	ctx := a.authenticate(r)
	a.accountMu.Lock()
	defer a.accountMu.Unlock()
	if addr == "" {
		deny(w, 400)
		return nil, false
	}
	if ctx.mode == authKey {
		fresh := a.byHash(ctx.fingerprint)
		if fresh.mode != authKey || fresh.item.Version != ctx.item.Version {
			deny(w, 401)
			return nil, false
		}
		ctx.item = fresh.item
	}
	if !a.allowed(ctx.item, addr) {
		if ctx.master {
			v1Error(w, 400, "domain unavailable", "bad_domain")
		} else {
			deny(w, 403)
		}
		return nil, false
	}
	d, e := a.ledger()
	if e != nil || d.Deleting[addr] {
		unavailable(w)
		return nil, false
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
			problem(w, 429, "quota_exceeded", "release an active address first")
			return nil, false
		}
		if holders == nil {
			holders = map[string]bool{}
			d.Addresses[addr] = holders
		}
		holders[id] = true
		if a.fault("addresses.write") != nil || a.fault("watch.write") != nil || a.saveAddresses(d) != nil {
			unavailable(w)
			return nil, false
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
			unavailable(w)
			return nil, false
		}
	}
	a.mu.Lock()
	a.watched[addr] = true
	a.mu.Unlock()
	return result, true
}
func (a *App) deleteAccount(w http.ResponseWriter, addr string) {
	// A completed deletion must fence off pending deliveries before re-registration.
	a.cycleMu.Lock()
	defer a.cycleMu.Unlock()
	a.accountMu.Lock()
	defer a.accountMu.Unlock()
	d, e := a.ledger()
	if e != nil || d.Deleting[addr] {
		unavailable(w)
		return
	}
	d.Deleting[addr] = true
	if a.saveAddresses(d) != nil {
		unavailable(w)
		return
	}
	if err := a.deleteUpstream(addr, ""); err != nil {
		delete(d.Deleting, addr)
		if a.saveAddresses(d) != nil {
			unavailable(w)
			return
		}
		upstreamError(w, err)
		return
	}
	if a.fault("account.commit") != nil || a.finishDelete(d, addr) != nil {
		unavailable(w)
		return
	}
	w.WriteHeader(204)
}
func (a *App) finishDelete(d registrations, addr string) error {
	t, e := a.tokenState()
	if e != nil {
		return e
	}
	for id, c := range t.Active {
		if c.Address == addr {
			delete(t.Active, id)
		}
	}
	if e = a.saveTokens(t); e != nil {
		return e
	}
	a.mu.Lock()
	delete(a.watched, addr)
	a.mu.Unlock()
	a.clearSeen(addr, "")
	q, e := a.readQueue()
	if e != nil {
		return e
	}
	for key, job := range q.Pending {
		if job.Address == addr {
			delete(q.Pending, key)
			q.Confirmed[key] = true
		}
	}
	if e = a.saveQueue(q); e != nil {
		return e
	}
	if e = a.markMailboxDeleted(addr); e != nil {
		return e
	}
	delete(d.Addresses, addr)
	delete(d.Deleting, addr)
	return a.saveAddresses(d)
}
func (a *App) v1CreateAccount(w http.ResponseWriter, r *http.Request) {
	ctx := a.authenticate(r)
	meta, err := a.loadDomainMeta()
	if err != nil {
		unavailable(w)
		return
	}
	var b map[string]any
	_ = decodeJSONBody(r.Body, &b)
	now := a.now().UTC()
	ttl := int64(3600)
	if v, ok := b["ttlSeconds"]; ok {
		n, ok := v.(json.Number)
		var err error
		ttl, err = n.Int64()
		if !ok || err != nil || ttl <= 0 || ttl > 86400 {
			deny(w, 400)
			return
		}
	}
	c := claims{V: 1, Version: 1, Iat: now.Unix(), Exp: now.Unix() + ttl, Issuer: ctx.actor(), Scopes: []string{"read"}}
	if v, ok := b["scopes"]; ok {
		xs, yes := v.([]any)
		c.Scopes = stringSlice(v)
		if !yes || len(xs) != len(c.Scopes) {
			deny(w, 400)
			return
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
			v1Error(w, 400, "invalid platform", "bad_platform")
			return
		}
		platformRaw = strings.TrimSpace(s)
	}
	platform := ""
	if platformRaw != "" {
		var ok bool
		platform, ok = normalizePlatformName(platformRaw)
		if !ok {
			v1Error(w, 400, "invalid platform", "bad_platform")
			return
		}
	}
	strategy := ""
	if v, ok := b["strategy"]; ok && v != nil {
		s, ok := v.(string)
		if !ok {
			v1Error(w, 400, "invalid strategy", "bad_strategy")
			return
		}
		strategy = strings.ToLower(strings.TrimSpace(s))
		if strategy != "" && strategy != "least_used" && strategy != "round_robin" && strategy != "random" {
			v1Error(w, 400, "invalid strategy", "bad_strategy")
			return
		}
	}
	if sub != "" && lower("subdomainLabel") != "" && sub != lower("subdomainLabel") {
		deny(w, 400)
		return
	}
	if sub == "" {
		sub = lower("subdomainLabel")
	}
	legacy := lower("address")
	if legacy != "" {
		part, domain, full := strings.Cut(legacy, "@")
		if l != "" && l != part || full && (canonical(legacy) == "" || d != "" && domain != d || sub != "") {
			deny(w, 400)
			return
		}
		if full && r.Pattern == "POST /v1/accounts/wildcard" {
			deny(w, 400)
			return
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
			unavailable(w)
			return
		}
		active = filterDomains(active, ctx.item)
		wantWild := sub != "" || r.Pattern == "POST /v1/accounts/wildcard"
		effStrategy := strategy
		if effStrategy == "" {
			effStrategy = "least_used"
		}
		picked, candidates, errCode, errMsg := a.selectDomain(meta, active, health, wantWild, platform, effStrategy)
		if errCode != "" {
			v1Error(w, 400, errMsg, errCode)
			return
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
		v1Error(w, 400, "invalid localPart", "bad_local")
		return
	}
	if sub == "" && r.Pattern == "POST /v1/accounts/wildcard" {
		sub = randomString(6)
	}
	mode := "fixed"
	if sub != "" {
		if !labelsValid(sub) {
			v1Error(w, 400, "invalid subdomain", "bad_subdomain")
			return
		}
		d = sub + "." + d
		mode = "wildcard"
	}
	c.Address = canonical(l + "@" + d)
	c.JTI = randomHex(16)
	if !c.valid(now.Unix()) {
		deny(w, 400)
		return
	}
	if q := r.URL.Query().Get("address"); q != "" && q != c.Address {
		deny(w, 400)
		return
	}
	data, ok := a.register(w, r, c.Address, &c)
	if !ok {
		return
	}
	a.bumpStat("v1_accounts_created", 1)
	a.recordDomainAccountCreated(c.Address)
	_ = a.recordMailboxHistory(c.Address, "api")
	data["mode"] = mode
	data["domain"] = d
	data["subdomain"] = sub
	data["selection"] = selection
	data["inboxType"] = "temp"
	data["source"] = "api"
	data["isActive"] = true
	data["createdAt"] = now.Format(time.RFC3339Nano)
	writeJSON(w, 201, map[string]any{"success": true, "data": data})
}
