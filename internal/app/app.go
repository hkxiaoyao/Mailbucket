// Mailbucket is an independent project built around Inbucket.
package app

import (
	"crypto/rand"

	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"

	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"time"
)

// Config contains every external dependency/path. Production uses the old Python
// paths verbatim; tests point these fields at isolated fixtures.
type Config struct {
	ListenAddr            string
	EnvFile               string
	KeysFile              string
	DomainsFile           string
	HealthFile            string
	UsageFile             string
	StatsFile             string
	WebhooksFile          string
	WebhookDeliveriesFile string
	OpenAPIFile           string
	SendLogFile           string
	MailboxHistoryFile    string
	HistoryEventsFile     string
	HistorySettingsFile   string
	HistoryStateFile      string
	HistoryArchiveDir     string
	DKIMKeyFile           string
	DKIMSelector          string
	UIFile                string
	ProxyFile             string // Deprecated: ignored, retained for Config source compatibility.
	MailDataBase          string
	InbucketURL           string
	MailHost              string
	DisableJobs           bool
	AllowPrivateWebhooks  bool
	RequireMigratedKeys   bool
}

func (c Config) withDefaults() Config {
	if c.ListenAddr == "" {
		c.ListenAddr = "127.0.0.1:8090"
	}
	if c.EnvFile == "" {
		c.EnvFile = "./data/mailbucket.env"
	}
	if c.KeysFile == "" {
		c.KeysFile = "./data/keys.json"
	}
	if c.DomainsFile == "" {
		c.DomainsFile = "./data/domains.json"
	}
	if c.HealthFile == "" {
		c.HealthFile = "./data/domain_health.json"
	}
	if c.UsageFile == "" {
		c.UsageFile = "./data/key_usage.json"
	}
	if c.StatsFile == "" {
		c.StatsFile = "./data/stats.json"
	}
	if c.WebhooksFile == "" {
		c.WebhooksFile = "./data/webhooks.json"
	}
	if c.WebhookDeliveriesFile == "" {
		c.WebhookDeliveriesFile = "./data/webhook_deliveries.json"
	}
	if c.SendLogFile == "" {
		c.SendLogFile = "./data/send_log.json"
	}
	if c.MailboxHistoryFile == "" {
		c.MailboxHistoryFile = "./data/mailbox_history.json"
	}
	if c.HistoryEventsFile == "" {
		c.HistoryEventsFile = "./data/history_events.json"
	}
	if c.HistorySettingsFile == "" {
		c.HistorySettingsFile = "./data/history_settings.json"
	}
	if c.HistoryStateFile == "" {
		c.HistoryStateFile = "./data/history_state.json"
	}
	if c.HistoryArchiveDir == "" {
		c.HistoryArchiveDir = "./data/archive"
	}
	if c.DKIMKeyFile == "" {
		c.DKIMKeyFile = "./data/dkim/private.pem"
	}
	if c.DKIMSelector == "" {
		c.DKIMSelector = "dkim"
	}
	if c.UIFile == "" {
		c.UIFile = "./prod/new_index.html"
	}
	if c.OpenAPIFile == "" {
		c.OpenAPIFile = "./baseline/openapi.yaml"
	}
	if c.MailDataBase == "" {
		c.MailDataBase = "./data/inbucket-full/mail"
	}
	if c.InbucketURL == "" {
		c.InbucketURL = "http://127.0.0.1:9000"
	}
	if c.MailHost == "" {
		if v := strings.TrimSpace(os.Getenv("MAILGO_MAIL_HOST")); v != "" {
			c.MailHost = v
		} else {
			c.MailHost = "mail.example.com"
		}
	}
	return c
}

type Key struct {
	ID        string                     `json:"id"`
	Name      string                     `json:"name"`
	Hash      string                     `json:"hash"`
	Algorithm string                     `json:"algorithm"`
	Version   int                        `json:"version"`
	Quota     int                        `json:"addressQuota"`
	Disabled  bool                       `json:"disabled"`
	Created   string                     `json:"created"`
	Domains   []string                   `json:"domains"`
	ExpiresAt *float64                   `json:"expires_at"`
	Extra     map[string]json.RawMessage `json:"-"`
}

// UnmarshalJSON/MarshalJSON retain fields introduced by old or future versions.
// This is essential for in-place upgrades of the production keys.json file.
func (k *Key) UnmarshalJSON(data []byte) error {
	type plain Key
	var known plain
	if err := json.Unmarshal(data, &known); err != nil {
		return err
	}
	*k = Key(known)
	if err := normalizeKey(k, data); err != nil {
		return err
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(data, &all); err != nil {
		return err
	}
	for _, name := range []string{"id", "name", "value", "algorithm", "hash", "version", "addressQuota", "disabled", "created", "domains", "expires_at"} {
		delete(all, name)
	}
	k.Extra = all
	return nil
}

func (k Key) MarshalJSON() ([]byte, error) {
	out := make(map[string]json.RawMessage, len(k.Extra)+6)
	for name, value := range k.Extra {
		out[name] = value
	}
	put := func(name string, value any) error {
		b, err := json.Marshal(value)
		if err != nil {
			return err
		}
		out[name] = b
		return nil
	}
	if err := put("id", k.ID); err != nil {
		return nil, err
	}
	if err := put("name", k.Name); err != nil {
		return nil, err
	}
	for n, v := range map[string]any{"hash": k.Hash, "algorithm": k.Algorithm, "version": k.Version, "addressQuota": k.Quota, "disabled": k.Disabled} {
		if err := put(n, v); err != nil {
			return nil, err
		}
	}
	if err := put("created", k.Created); err != nil {
		return nil, err
	}
	if err := put("domains", k.Domains); err != nil {
		return nil, err
	}
	if err := put("expires_at", k.ExpiresAt); err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

type keysDocument struct {
	Keys []Key `json:"keys"`
}

type authMode int

const (
	authNone authMode = iota
	authKey
	authTemp
)

type authContext struct {
	mode                         authMode
	address                      string
	item                         Key
	claims                       claims
	sessionID, csrf, fingerprint string
	master                       bool
}

// App is deliberately standard-library-only for the HTTP control plane.
type App struct {
	cfg    Config
	mux    *http.ServeMux
	client *http.Client
	ui     http.Handler

	mu      sync.RWMutex
	watched map[string]bool

	seenMu sync.RWMutex
	seen   map[string]map[string]struct{}

	stateMu sync.RWMutex
	stats   map[string]any
	usage   map[string]usageRow

	webhookMu sync.Mutex
	historyMu sync.Mutex

	mxMu     sync.RWMutex
	mxLookup func(string) ([]string, error)
	healthMu sync.Mutex

	cfMu      sync.RWMutex
	cfBaseURL string
	cfClient  *http.Client

	domainStatsMu  sync.Mutex
	domainStats    map[string]DomainStats
	domainObserved map[string]struct{}
	rrCounter      uint64

	addrMetaMu sync.Mutex
	backupMu   sync.Mutex

	sse              *sseHub
	registeredRoutes []string

	sendMu     sync.RWMutex
	rawSender  func(mx, from string, to []string, raw []byte) error
	dkimSigner func(raw []byte, domain string) ([]byte, error)

	stopOnce sync.Once
	stopMu   sync.Mutex
	stopped  bool
	stopCh   chan struct{}
	jobsWG   sync.WaitGroup

	security
}

func New(cfg Config) (*App, error) {
	cfg = cfg.withDefaults()
	if cfg.EnvFile == "" || cfg.KeysFile == "" || cfg.DomainsFile == "" {
		return nil, errors.New("required paths are empty")
	}
	a := &App{
		cfg:            cfg,
		mux:            http.NewServeMux(),
		client:         &http.Client{Timeout: 15 * time.Second, CheckRedirect: noRedirect},
		watched:        make(map[string]bool),
		seen:           make(map[string]map[string]struct{}),
		stats:          defaultStats(),
		usage:          make(map[string]usageRow),
		mxLookup:       netMXLookup,
		cfBaseURL:      defaultCloudflareBaseURL,
		cfClient:       &http.Client{Timeout: 10 * time.Second, CheckRedirect: noRedirect},
		domainStats:    make(map[string]DomainStats),
		domainObserved: make(map[string]struct{}),
		sse:            newSSEHub(),
		stopCh:         make(chan struct{}),
	}
	a.rawSender = smtpRawSender
	a.dkimSigner = a.signDKIM
	if err := a.initialize(); err != nil {
		return nil, err
	}
	a.ui = newUI(cfg.UIFile).Handler()
	a.loadState()
	if err := a.migrateLegacyHistory(); err != nil {
		return nil, err
	}
	a.routes()
	if !cfg.DisableJobs {
		_, _ = a.scanHistory()
		a.startJobs()
	}
	return a, nil
}

func (a *App) Handler() http.Handler { return a.countedHandler() }

func (a *App) routes() {
	a.route("GET /health", a.health)
	a.mux.Handle("GET /{$}", a.ui)
	a.mux.Handle("GET /index.html", a.ui)
	a.route("GET /auth", a.authRequest)
	a.route("POST /auth", a.authRequest)
	a.route("OPTIONS /auth", a.authRequest)

	a.route("GET /api/domains", a.apiDomains)
	a.route("POST /api/domains", a.apiDomainsAdd)
	a.route("GET /api/domains/status", a.apiDomainsStatus)
	a.route("PUT /api/domains/platforms", a.apiDomainPlatforms)
	a.route("PUT /api/domains/{domain}", a.apiDomainToggle)
	a.route("DELETE /api/domains/{domain}", a.apiDomainDelete)
	a.route("GET /api/cloudflare/accounts", a.listCloudflareAccounts)
	a.route("POST /api/cloudflare/accounts", a.createCloudflareAccount)
	a.route("PUT /api/cloudflare/accounts/{id}", a.updateCloudflareAccount)
	a.route("DELETE /api/cloudflare/accounts/{id}", a.deleteCloudflareAccount)
	a.route("POST /api/cloudflare/accounts/{id}/test", a.testCloudflareAccount)
	a.route("POST /api/cloudflare/rekey", a.rekeyCloudflareAccounts)
	a.route("GET /api/cloudflare/zones", a.listCloudflareZones)
	a.route("GET /api/keys", a.listKeys)
	a.route("POST /api/keys", a.createKey)
	a.route("PUT /api/keys/{kid}", a.updateKey)
	a.route("DELETE /api/keys/{kid}", a.deleteKey)
	a.route("GET /api/audit/overview", a.auditOverview)
	a.route("GET /api/audit/mailbox/{name}", a.auditMailbox)
	a.route("GET /api/audit/health", a.auditHealth)
	a.route("GET /api/audit/recent", a.auditRecent)
	a.route("GET /api/audit/recent/message", a.auditRecentMessage)
	a.route("GET /api/audit/recent/message/raw", a.auditRecentMessageRaw)
	a.route("GET /api/history/overview", a.historyOverview)
	a.route("GET /api/history/messages", a.historyMessages)
	a.route("GET /api/history/messages/{id}", a.historyMessageDetail)
	a.route("DELETE /api/history/messages/{id}", a.historyMessageDelete)
	a.route("GET /api/history/mailboxes", a.historyMailboxes)
	a.route("POST /api/history/mailboxes", a.historyMailboxCreate)
	a.route("PATCH /api/history/mailboxes/{id}", a.historyMailboxUpdate)
	a.route("DELETE /api/history/mailboxes/{id}", a.historyMailboxDelete)
	a.route("GET /api/history/sends", a.historySends)
	a.route("PATCH /api/history/sends/{id}", a.historySendPatch)
	a.route("PATCH /api/history/events", a.historyBatchPatch)
	a.route("POST /api/history/cleanup/preview", a.historyCleanupPreview)
	a.route("POST /api/history/cleanup", a.historyCleanup)
	a.route("GET /api/history/settings", a.historySettingsHTTP)
	a.route("PUT /api/history/settings", a.historySettingsHTTP)
	a.route("GET /api/history/views", a.historySavedViewsHTTP)
	a.route("POST /api/history/views", a.historySavedViewsHTTP)
	a.route("DELETE /api/history/views", a.historySavedViewsHTTP)
	a.route("POST /api/history/rescan", a.historyRescan)
	a.route("GET /api/history/export", a.historyExport)
	a.route("GET /api/wh", a.legacyWebhookList)
	a.route("POST /api/wh", a.legacyWebhookCreate)
	a.route("DELETE /api/wh/{wid}", a.legacyWebhookDelete)
	a.route("POST /api/wh/{wid}/test", a.legacyWebhookTest)
	a.route("POST /api/wh/watch", a.webhookWatch)
	a.route("GET /v1/me/webhooks", a.yydsWebhookList)
	a.route("POST /v1/me/webhooks", a.yydsWebhookCreate)
	a.route("PATCH /v1/me/webhooks/{wid}", a.yydsWebhookPatch)
	a.route("DELETE /v1/me/webhooks/{wid}", a.yydsWebhookDelete)
	a.route("POST /v1/me/webhooks/{wid}/test", a.yydsWebhookTest)
	a.route("POST /v1/me/webhooks/{wid}/rotate-secret", a.yydsWebhookRotate)
	a.route("GET /v1/me/webhooks/{wid}/deliveries", a.yydsWebhookDeliveries)
	a.route("GET /v1/domains", a.v1Domains)
	a.route("GET /v1/plans", a.v1Plans)
	a.route("GET /v1/pricing", a.v1Pricing)
	a.route("GET /v1/domain-reward/config", a.v1DomainReward)
	a.route("GET /v1/stats", a.v1Stats)
	a.route("GET /v1/llms.txt", a.v1LLMSText)
	a.route("GET /v1/openapi.json", a.v1OpenAPIJSON)
	a.route("GET /v1/error-codes", a.v1ErrorCodes)
	a.route("GET /v1/openapi.yaml", a.v1OpenAPIYAML)
	a.route("POST /send", a.sendMailHTTP)
	a.route("GET /send/log", a.sendLogHTTP)

	// Register static paths before wildcard patterns. ServeMux resolves by
	// specificity, but keeping this order documents the Python compatibility trap.
	a.route("GET /v1/accounts/me", a.v1AccountMe)
	a.route("POST /v1/accounts/batch", a.v1CreateAccountBatch)
	a.route("POST /v1/accounts/wildcard", a.v1CreateAccount)
	a.route("POST /v1/accounts", a.v1CreateAccount)
	a.route("GET /v1/inboxes/{iid}", a.v1InboxDetail)
	a.route("GET /v1/inboxes/{iid}/messages", a.v1InboxMessages)
	a.route("GET /v1/accounts/{aid}", a.v1AccountDetail)
	a.route("DELETE /v1/accounts/{aid}", a.v1AccountDelete)
	a.route("GET /v1/messages/next", a.v1MessageNext)
	a.route("GET /v1/events", a.v1Events)
	a.route("POST /v1/messages/mark-read", a.v1MarkRead)
	a.route("GET /v1/messages", a.v1Messages)
	a.route("GET /v1/messages/{mid}", a.v1MessageDetail)
	a.route("PATCH /v1/messages/{mid}", a.v1MessagePatch)
	a.route("DELETE /v1/messages/{mid}", a.v1MessageDelete)
	a.route("GET /v1/sources/{mid}", a.v1MessageSource)
	a.route("POST /v1/token", a.v1TokenRefresh)
	a.route("POST /v1/token/revoke", a.revoke)
	a.route("POST /logout", a.logout)
	a.route("DELETE /v1/messages", a.v1MessageDelete)
	a.route("POST /api/domains/{domain}/challenge", a.verifyDomain)
	a.route("POST /api/domains/{domain}/verify", a.verifyDomain)
	a.route("GET /metrics", a.metricsHTTP)
	a.route("GET /api/backup/settings", a.backupSettingsGetHTTP)
	a.route("PUT /api/backup/settings", a.backupSettingsPutHTTP)
	a.route("POST /api/backup/run", a.backupRunHTTP)
	a.route("GET /api/audit/events", a.auditEvents)
}

// RegisteredRoutesForTest returns every route pattern registered through App.route.
func (a *App) RegisteredRoutesForTest() []string {
	return append([]string(nil), a.registeredRoutes...)
}

func (a *App) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) masterKey() string {
	b, err := readFile(a.cfg.EnvFile)
	if err != nil {
		return ""
	}
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(k) == "API_KEY" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func (a *App) readKeys() ([]Key, error) {
	var doc keysDocument
	if err := readJSON(a.cfg.KeysFile, &doc); err != nil {
		return nil, err
	}
	return doc.Keys, nil
}

func (a *App) loadKeys() []Key {
	keys, _ := a.readKeys()
	return keys
}

func (a *App) loadDomainMeta() (map[string]any, error) {
	var meta map[string]any
	if err := readJSON(a.cfg.DomainsFile, &meta); err != nil {
		return nil, err
	}
	if meta == nil {
		meta = map[string]any{}
	}
	return meta, nil
}

func stringSlice(value any) []string {
	switch xs := value.(type) {
	case []string:
		return append([]string(nil), xs...)
	case []any:
		out := make([]string, 0, len(xs))
		for _, item := range xs {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func stringSet(xs []string) map[string]struct{} {
	out := make(map[string]struct{}, len(xs))
	for _, x := range xs {
		out[x] = struct{}{}
	}
	return out
}

func (a *App) activeDomains() ([]string, map[string]map[string]any, error) {
	meta, err := a.loadDomainMeta()
	if err != nil {
		return nil, nil, err
	}
	all := stringSlice(meta["domains"])
	enabledRaw, hasEnabled := meta["enabled"]
	enabled := all
	if hasEnabled {
		enabled = stringSlice(enabledRaw)
	}
	enabledSet := stringSet(enabled)

	healthResults := map[string]map[string]any{}
	var health map[string]any
	if readJSON(a.cfg.HealthFile, &health) == nil {
		if rawResults, ok := health["results"].(map[string]any); ok {
			for domain, value := range rawResults {
				if row, ok := value.(map[string]any); ok {
					healthResults[domain] = row
				}
			}
		}
	}

	active := make([]string, 0, len(all))
	for _, domain := range all {
		if _, ok := enabledSet[domain]; !ok {
			continue
		}
		if !a.verified(domain) || !boolAny(healthResults[domain]["mx_ok"]) {
			continue
		}
		active = append(active, domain)
	}
	return active, healthResults, nil
}

func (a *App) apiDomains(w http.ResponseWriter, r *http.Request) {
	ctx := a.authenticate(r)
	if ctx.mode == authNone {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
		return
	}
	meta, err := a.loadDomainMeta()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "domains unavailable"})
		return
	}
	active, _, _ := a.activeDomains()
	activeSet := stringSet(active)
	all := stringSlice(meta["domains"])
	invalid := make([]string, 0)
	for _, domain := range all {
		if _, ok := activeSet[domain]; !ok {
			invalid = append(invalid, domain)
		}
	}
	sending := make([]string, 0)
	for _, domain := range stringSlice(meta["sending"]) {
		if _, ok := activeSet[domain]; ok {
			sending = append(sending, domain)
		}
	}
	meta["sendEnabled"] = a.sending
	if !ctx.master {
		active = filterDomains(active, ctx.item)
		meta = map[string]any{"domains": active, "sending": []string{}, "invalid": []string{}, "sendEnabled": false}
		writeJSON(w, 200, meta)
		return
	}
	meta["domains"] = active
	meta["invalid"] = invalid
	meta["sending"] = sending
	var health map[string]any
	if readJSON(a.cfg.HealthFile, &health) == nil {
		meta["checked_at"] = health["checked_at"]
	}
	writeJSON(w, http.StatusOK, meta)
}

func (a *App) v1Domains(w http.ResponseWriter, _ *http.Request) {
	active, health, err := a.activeDomains()
	if err != nil {
		unavailable(w)
		return
	}
	rows := make([]map[string]any, 0, len(active))
	for _, domain := range active {
		mx := boolAny(health[domain]["mx_ok"])
		rows = append(rows, map[string]any{
			"id": domain, "domain": domain, "isPublic": true,
			"isVerified": a.verified(domain), "isMxValid": mx, "isCnameValid": false,
			"sourceType": "inbucket",
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "data": rows})
}

var localPartRE = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,32}$`)

func (a *App) v1AccountMe(w http.ResponseWriter, r *http.Request) {
	ctx := a.authenticate(r)
	if ctx.mode == authNone {
		v1Error(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	if ctx.mode != authTemp {
		v1Error(w, http.StatusBadRequest, "no temp inbox; use POST /v1/accounts first", "no_temp_inbox")
		return
	}
	messages, ok := a.fetchMailbox(w, ctx.address)
	if !ok {
		return
	}
	count := len(messages)
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data": map[string]any{
			"id": ctx.address, "address": ctx.address, "inboxType": "temp",
			"source": "api", "expiresAt": ctx.claims.expiry(), "isActive": true,
			"messageCount": count, "createdAt": "",
		},
	})
}

func (a *App) v1Messages(w http.ResponseWriter, r *http.Request) {
	address := r.URL.Query().Get("address")
	if address == "" {
		v1Error(w, http.StatusBadRequest, "address required", "missing_address")
		return
	}
	a.v1ListMessages(w, r, address)
}

func randomString(n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	buf := make([]byte, n)
	raw := make([]byte, n)
	rand.Read(raw)
	for i, b := range raw {
		buf[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(buf)
}

func text(v any) string {
	if v == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func decodeJSON(r io.Reader, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r, 2<<20))
	dec.UseNumber()
	return dec.Decode(dst)
}

// decodeJSONBody 解码请求体：空 body 视为空对象（兼容旧行为），
// 非空但 JSON 非法则返回错误，由调用方回 400。
func decodeJSONBody(r io.Reader, dst any) error {
	err := decodeJSON(r, dst)
	if err != nil && errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func v1Error(w http.ResponseWriter, status int, message, code string) {
	writeJSON(w, status, map[string]any{"success": false, "error": message, "errorCode": code})
}

// Kept here for the next TDD slices: numeric conversion compatible with JSON
// numbers and old string values.
func number(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case json.Number:
		f, _ := x.Float64()
		return f
	case string:
		f, _ := strconv.ParseFloat(x, 64)
		return f
	default:
		return 0
	}
}

func sortedStrings(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
