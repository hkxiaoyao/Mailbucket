package app

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type window struct {
	end   time.Time
	count int
}
type session struct {
	hash, csrf string
	end        time.Time
}
type security struct {
	now                                                      func() time.Time
	fault                                                    func(string) error
	txt                                                      func(string) ([]string, error)
	sending                                                  bool
	quota                                                    int
	trusted                                                  []netip.Prefix
	limits                                                   map[string]int
	limitMu, sessionMu, accountMu, adminMu, cycleMu, auditMu sync.Mutex
	windows                                                  map[string]window
	sessions                                                 map[string]session
	network                                                  webhookNetwork
}

func (a *App) SetClockForTest(fn func() time.Time)                   { a.now = fn }
func (a *App) SetFaultForTest(fn func(string) error)                 { a.fault = fn }
func (a *App) SetTXTLookupForTest(fn func(string) ([]string, error)) { a.txt = fn }
func (a *App) path(file string) string                               { return filepath.Join(filepath.Dir(a.cfg.KeysFile), file) }
func (a *App) initialize() error {
	a.now = time.Now
	a.fault = func(string) error { return nil }
	a.txt = net.LookupTXT
	a.sending = os.Getenv("MAILGO_SEND_ENABLED") == "true"
	a.limits = map[string]int{"LOGIN": 5, "CREATE": 20, "READ": 120, "SEND": 5, "ADDRESS_QUOTA": 2000}
	for name := range a.limits {
		env := "MAILGO_RATE_" + name
		if name == "ADDRESS_QUOTA" {
			env = "MAILGO_" + name
		}
		if s, ok := os.LookupEnv(env); ok {
			v, e := strconv.Atoi(s)
			if e != nil || v <= 0 {
				return errors.New("invalid " + env)
			}
			a.limits[name] = v
		}
	}
	a.quota = a.limits["ADDRESS_QUOTA"]
	a.windows = map[string]window{}
	a.sessions = map[string]session{}
	if s := os.Getenv("MAILGO_TRUSTED_PROXIES"); s != "" {
		for _, entry := range strings.Split(s, ",") {
			p, e := netip.ParsePrefix(strings.TrimSpace(entry))
			if e != nil {
				return errors.New("invalid trusted proxy")
			}
			a.trusted = append(a.trusted, p)
		}
	}
	if a.masterKey() == "" {
		return errors.New("missing API_KEY")
	}
	if err := a.prepareState(); err != nil {
		return err
	}
	if err := a.migrateCloudflareTokens(); err != nil {
		return err
	}
	return a.restoreAccounts()
}
func (a *App) trustedIP(ip netip.Addr) bool {
	for _, p := range a.trusted {
		if p.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}
func (a *App) clientIP(r *http.Request) string {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return "unknown"
	}
	host = peer.Unmap().String()
	if !a.trustedIP(peer) {
		return host
	}
	chain := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
	if chain == "" {
		chain = r.Header.Get("X-Real-IP")
	}
	var ips []netip.Addr
	for _, part := range strings.Split(chain, ",") {
		ip, e := netip.ParseAddr(strings.TrimSpace(part))
		if e != nil || ip.Zone() != "" {
			return host
		}
		ips = append(ips, ip.Unmap())
	}
	for i := len(ips) - 1; i >= 0; i-- {
		if !a.trustedIP(ips[i]) || i == 0 {
			return ips[i].String()
		}
	}
	return host
}
func (a *App) take(bucket, ip, actor string) int {
	a.limitMu.Lock()
	defer a.limitMu.Unlock()
	now := a.now()
	ids := []string{bucket + ":ip:" + ip}
	if actor != "" {
		ids = append(ids, bucket+":actor:"+actor)
	}
	if len(a.windows) > 4096 {
		for k, v := range a.windows {
			if !now.Before(v.end) {
				delete(a.windows, k)
			}
		}
	}
	for _, k := range ids {
		v := a.windows[k]
		if now.Before(v.end) && v.count >= a.limits[bucket] {
			return 1 + int(v.end.Sub(now)/time.Second)
		}
	}
	for _, k := range ids {
		v := a.windows[k]
		if !now.Before(v.end) {
			v = window{end: now.Add(time.Minute)}
		}
		v.count++
		a.windows[k] = v
	}
	return 0
}
func hashOf(v string) string { s := sha256.Sum256([]byte(v)); return hex.EncodeToString(s[:]) }
func equal(x, y string) bool { return hmac.Equal([]byte(x), []byte(y)) }
func (a *App) byHash(hash string) authContext {
	master := a.masterKey()
	if master == "" || hash == "" {
		return authContext{}
	}
	if equal(hashOf(master), hash) {
		return authContext{mode: authKey, master: true, fingerprint: hash}
	}
	for _, k := range a.loadKeys() {
		if equal(hash, k.Hash) && a.liveKey(k) {
			return authContext{mode: authKey, item: k, fingerprint: hash}
		}
	}
	return authContext{}
}
func (a *App) liveKey(k Key) bool {
	return (k.ExpiresAt == nil || float64(a.now().Unix()) < *k.ExpiresAt)
}
func (c authContext) actor() string {
	if c.master {
		return "master"
	}
	if c.mode == authTemp {
		return "temp:" + c.address
	}
	if c.mode == authKey {
		return "key:" + c.item.ID
	}
	return "anonymous"
}

type authSlot struct{}

func (a *App) authenticate(r *http.Request) authContext {
	c, _ := r.Context().Value(authSlot{}).(authContext)
	return c
}

const cookieName = "__Host-mailbucket"

func (a *App) identify(r *http.Request) (authContext, error) {
	if r.Header.Values("Authorization") != nil {
		t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			return authContext{}, nil
		}
		if strings.HasPrefix(t, "tmp_") {
			return a.parseTemp(t)
		}
		return a.byHash(hashOf(t)), nil
	}
	if r.Header.Values("X-API-Key") != nil {
		return a.byHash(hashOf(r.Header.Get("X-API-Key"))), nil
	}
	cookie, e := r.Cookie(cookieName)
	if e != nil {
		return authContext{}, nil
	}
	a.sessionMu.Lock()
	s := a.sessions[cookie.Value]
	a.sessionMu.Unlock()
	if !a.now().Before(s.end) {
		return authContext{}, nil
	}
	c := a.byHash(s.hash)
	c.sessionID = cookie.Value
	c.csrf = s.csrf
	return c, nil
}
func (a *App) recheck(w http.ResponseWriter, r *http.Request) bool {
	c, e := a.identify(r)
	if e != nil {
		unavailable(w)
		return false
	}
	old := a.authenticate(r)
	if c.mode == authNone || c.actor() != old.actor() || c.mode == authKey && !a.allowed(c.item, r.URL.Query().Get("address")) {
		deny(w, 401)
		return false
	}
	return true
}
func sameSite(r *http.Request) bool {
	site := r.Header.Get("Sec-Fetch-Site")
	if site != "" && site != "same-origin" {
		return false
	}
	origin := r.Header.Get("Origin")
	return origin == "https://"+r.Host || origin == "" && site == "same-origin" && r.Method == "GET"
}
func cookie(id string, age int) *http.Cookie {
	return &http.Cookie{Name: cookieName, Value: id, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: age}
}
func (a *App) authRequest(w http.ResponseWriter, r *http.Request) {
	c := a.authenticate(r)
	if r.Method == "POST" {
		if c.mode == authTemp {
			deny(w, 403)
			return
		}
		if c.mode == authKey && (r.Header.Get("X-API-Key") != "" || r.Header.Get("Authorization") != "") {
			writeJSON(w, 200, map[string]any{"ok": true})
			return
		}
		if !sameSite(r) {
			deny(w, 403)
			return
		}
		mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		var req struct {
			Password string `json:"password"`
		}
		if mt != "application/json" || decodeJSONBody(r.Body, &req) != nil || req.Password == "" {
			deny(w, 401)
			return
		}
		c = a.byHash(hashOf(req.Password))
		if c.mode != authKey {
			deny(w, 401)
			return
		}
		if a.fault("random") != nil {
			unavailable(w)
			return
		}
		id := randomHex(32)
		c.csrf = randomHex(32)
		a.sessionMu.Lock()
		for k, s := range a.sessions {
			if !a.now().Before(s.end) {
				delete(a.sessions, k)
			}
		}
		if old, e := r.Cookie(cookieName); e == nil {
			delete(a.sessions, old.Value)
		}
		a.sessions[id] = session{c.fingerprint, c.csrf, a.now().Add(8 * time.Hour)}
		a.sessionMu.Unlock()
		http.SetCookie(w, cookie(id, 28800))
	}
	if c.mode == authNone {
		deny(w, 401)
		return
	}
	w.Header().Set("X-CSRF-Token", c.csrf)
	writeJSON(w, 200, map[string]any{"ok": true, "master": c.master, "csrfToken": c.csrf})
}
func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	c := a.authenticate(r)
	if c.sessionID == "" {
		deny(w, 403)
		return
	}
	a.sessionMu.Lock()
	delete(a.sessions, c.sessionID)
	a.sessionMu.Unlock()
	http.SetCookie(w, cookie("", -1))
	w.WriteHeader(204)
}
func problem(w http.ResponseWriter, n int, code, msg string) {
	writeJSON(w, n, map[string]any{"ok": false, "success": false, "error": msg, "errorCode": code})
}
func unavailable(w http.ResponseWriter) { problem(w, 503, "unavailable", "state unavailable") }
func deny(w http.ResponseWriter, n int) {
	problem(w, n, strings.ToLower(strings.ReplaceAll(http.StatusText(n), " ", "_")), http.StatusText(n))
}
func (a *App) limited(w http.ResponseWriter, r *http.Request, bucket, actor string) bool {
	if n := a.take(bucket, a.clientIP(r), actor); n > 0 {
		a.rejectLimited(w, r, n)
		return true
	}
	return false
}
func (a *App) rejectLimited(w http.ResponseWriter, r *http.Request, n int) {
	w.Header().Set("Retry-After", strconv.Itoa(n))
	a.requestAudit(r, "rate.reject", "failure", 429)
	problem(w, 429, "rate_limited", "rate limit reached")
}

// blocked reports whether the bucket is already exhausted for this source without
// consuming quota, so credential checks cannot become a success/failure oracle.
func (a *App) blocked(bucket, ip string) int {
	a.limitMu.Lock()
	defer a.limitMu.Unlock()
	now := a.now()
	v := a.windows[bucket+":ip:"+ip]
	if now.Before(v.end) && v.count >= a.limits[bucket] {
		return 1 + int(v.end.Sub(now)/time.Second)
	}
	return 0
}
func (a *App) route(pattern string, handler http.HandlerFunc) {
	a.registeredRoutes = append(a.registeredRoutes, pattern)
	method, path, _ := strings.Cut(pattern, " ")
	switch path {
	case "/health", "/v1/domains", "/v1/plans", "/v1/pricing", "/v1/domain-reward/config", "/v1/stats", "/v1/llms.txt", "/v1/openapi.json", "/v1/error-codes", "/v1/openapi.yaml":
		a.mux.HandleFunc(pattern, handler)
		return
	}
	a.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if method == "OPTIONS" {
			w.WriteHeader(200)
			return
		}
		if len(r.Header.Values("Authorization"))+len(r.Header.Values("X-API-Key")) > 1 {
			deny(w, 400)
			return
		}
		if a.masterKey() == "" {
			unavailable(w)
			return
		}
		explicit := r.Header.Values("Authorization") != nil || r.Header.Values("X-API-Key") != nil
		login := path == "/auth" && (method == "POST" || explicit)
		if login && a.limited(w, r, "LOGIN", "") {
			return
		}
		if explicit && !login {
			// Explicit credentials must not bypass the login throttle: once the
			// source is blocked, verify nothing and answer 429 for any credential.
			if n := a.blocked("LOGIN", a.clientIP(r)); n > 0 {
				a.rejectLimited(w, r, n)
				return
			}
		}
		c, e := a.identify(r)
		if e != nil {
			unavailable(w)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), authSlot{}, c))
		body, err := io.ReadAll(io.LimitReader(r.Body, (2<<20)+1))
		if len(body) > 2<<20 {
			deny(w, 413)
			return
		}
		var obj map[string]any
		if err != nil || len(body) > 0 && (strictJSON(body, &obj) != nil || obj == nil) {
			problem(w, 400, "bad_request", "invalid JSON body")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		if path == "/auth" && method == "POST" && !explicit {
			if pwd, ok := obj["password"].(string); ok {
				actor := a.byHash(hashOf(pwd))
				actor.sessionID = c.sessionID
				r = r.WithContext(context.WithValue(r.Context(), authSlot{}, actor))
			}
		}
		if op := auditAction(pattern, obj); op != "" {
			rec := &statusWriter{ResponseWriter: w, status: 200}
			w = rec
			defer func() {
				result := "success"
				if rec.status >= 400 {
					result = "failure"
				}
				a.requestAudit(r, op, result, rec.status)
			}()
			if method != "GET" && a.requestAudit(r, op, "intent", 0) != nil {
				unavailable(w)
				return
			}
		}
		if path == "/v1/messages" && r.URL.Query().Get("address") == "" {
			v1Error(w, 400, "address required", "missing_address")
			return
		}
		if c.mode == authNone && (path != "/auth" || method != "POST" || explicit) {
			if explicit && !login && a.limited(w, r, "LOGIN", "") {
				return
			}
			deny(w, 401)
			return
		}
		if c.sessionID != "" && path != "/auth" && (method != "GET" || path == "/v1/messages/next" || path == "/api/audit/health") && (!sameSite(r) || !equal(c.csrf, r.Header.Get("X-CSRF-Token"))) {
			deny(w, 403)
			return
		}
		if c.mode == authKey {
			a.recordUsage(c.fingerprint, a.clientIP(r))
		}
		if path == "/auth" {
			handler(w, r)
			return
		}
		managed := strings.HasPrefix(path, "/api/") && path != "/api/wh/watch" && !(path == "/api/domains" && method == "GET") || strings.HasPrefix(path, "/v1/me/") || strings.HasPrefix(path, "/send") || path == "/metrics"
		if managed && !c.master || path == "/send" && !a.sending {
			deny(w, 403)
			return
		}
		create := method == "POST" && (path == "/v1/accounts" || path == "/v1/accounts/wildcard" || path == "/v1/accounts/batch" || path == "/api/wh/watch" || path == "/api/history/mailboxes" || path == "/api/domains" || path == "/api/cloudflare/accounts" || path == "/api/cloudflare/rekey" || path == "/api/backup/run")
		if c.mode == authTemp {
			scope := "read"
			switch {
			case strings.HasPrefix(path, "/v1/token"):
				scope = ""
			case path == "/api/wh/watch":
				scope = "watch"
			case create || path == "/api/domains":
				deny(w, 403)
				return
			case method == "DELETE" && strings.HasPrefix(path, "/v1/accounts/"):
				scope = "delete_account"
			case method == "DELETE":
				scope = "delete_message"
			case path == "/v1/messages/next" || method == "PATCH" || path == "/v1/messages/mark-read":
				scope = "seen"
			}
			if scope != "" && !containsString(c.claims.Scopes, scope) {
				deny(w, 403)
				return
			}
		}
		if d := r.PathValue("domain"); d != "" && !validDomain(d) {
			deny(w, 400)
			return
		}
		if !checkAddress(w, r, obj, c, path) {
			return
		}
		if create && a.limited(w, r, "CREATE", c.actor()) {
			return
		}
		if (method == "GET" && (strings.HasPrefix(path, "/v1/messages") || strings.HasPrefix(path, "/v1/events") || strings.HasPrefix(path, "/v1/accounts") || strings.HasPrefix(path, "/v1/inboxes") || strings.HasPrefix(path, "/v1/sources") || strings.HasPrefix(path, "/api/audit/mailbox")) || path == "/v1/messages/mark-read") && a.limited(w, r, "READ", c.actor()) {
			return
		}
		if strings.HasPrefix(path, "/api/keys") || strings.HasPrefix(path, "/api/domains") || strings.HasPrefix(path, "/api/cloudflare") || strings.HasPrefix(path, "/api/backup") || strings.HasPrefix(path, "/api/wh") && path != "/api/wh/watch" || strings.HasPrefix(path, "/v1/me/webhooks") {
			a.adminMu.Lock()
			defer a.adminMu.Unlock()
			if !a.adminStateOK(path) {
				unavailable(w)
				return
			}
		}
		handler(w, r)
	})
}
func checkAddress(w http.ResponseWriter, r *http.Request, obj map[string]any, c authContext, path string) bool {
	q, e := url.ParseQuery(r.URL.RawQuery)
	if e != nil || len(q["address"]) > 1 {
		deny(w, 400)
		return false
	}
	if mid := r.PathValue("mid"); mid != "" && !messageIDPattern.MatchString(mid) {
		deny(w, 400)
		return false
	}
	var target string
	for _, key := range []string{"aid", "iid", "name"} {
		if v := r.PathValue(key); v != "" {
			if key != "name" {
				v = addressFromID(v)
			}
			target = canonical(v)
			if target == "" {
				deny(w, 400)
				return false
			}
			r.SetPathValue(key, target)
		}
	}
	if path == "/v1/accounts/me" {
		target = c.address
	}
	if q.Has("address") {
		addr := canonical(q.Get("address"))
		if addr == "" || target != "" && target != addr {
			deny(w, 400)
			return false
		}
		target = addr
		q.Set("address", addr)
		r.URL.RawQuery = q.Encode()
	}
	for _, key := range []string{"address", "mailbox"} {
		if v, ok := obj[key]; ok && target != "" {
			if body := canonical(text(v)); body != "" && body != target {
				deny(w, 400)
				return false
			}
		}
	}
	return true
}
