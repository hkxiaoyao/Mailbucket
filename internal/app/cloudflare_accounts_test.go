package app_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type multiCFZone struct {
	ID     string
	Name   string
	Status string
}

type mockMultiCloudflare struct {
	mu      sync.Mutex
	zones   map[string][]multiCFZone  // token -> zones
	records map[string][]mockCFRecord // token + ":" + zoneID -> records
	created map[string][]mockCFRecord // token -> created records
	failTok map[string]bool
}

func newMockMultiCloudflare(t *testing.T) (*mockMultiCloudflare, *httptest.Server) {
	t.Helper()
	m := &mockMultiCloudflare{
		zones:   map[string][]multiCFZone{},
		records: map[string][]mockCFRecord{},
		created: map[string][]mockCFRecord{},
		failTok: map[string]bool{},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		w.Header().Set("Content-Type", "application/json")
		if !ok || m.failTok[tok] {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(object{"success": false, "errors": []object{{"code": 10000, "message": "Invalid token " + tok}}})
			return
		}
		zones, known := m.zones[tok]
		if !known {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(object{"success": false, "errors": []object{{"code": 10000, "message": "Authentication error"}}})
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			wantName := strings.ToLower(r.URL.Query().Get("name"))
			res := []object{}
			for _, z := range zones {
				if wantName == "" || strings.EqualFold(z.Name, wantName) {
					st := z.Status
					if st == "" {
						st = "active"
					}
					res = append(res, object{"id": z.ID, "name": z.Name, "status": st})
				}
			}
			_ = json.NewEncoder(w).Encode(object{
				"success": true, "errors": []any{}, "result": res,
				"result_info": object{"total_count": len(res)},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/zones/") && strings.HasSuffix(r.URL.Path, "/dns_records"):
			zoneID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/zones/"), "/dns_records")
			typ := strings.ToUpper(r.URL.Query().Get("type"))
			name := strings.ToLower(r.URL.Query().Get("name"))
			res := []mockCFRecord{}
			for _, rec := range m.records[tok+":"+zoneID] {
				if (typ == "" || strings.EqualFold(rec.Type, typ)) && (name == "" || strings.EqualFold(rec.Name, name)) {
					res = append(res, rec)
				}
			}
			_ = json.NewEncoder(w).Encode(object{"success": true, "errors": []any{}, "result": res})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/zones/") && strings.HasSuffix(r.URL.Path, "/dns_records"):
			zoneID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/zones/"), "/dns_records")
			var rec mockCFRecord
			if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			rec.ID = fmt.Sprintf("rec-%s-%d", zoneID, len(m.created[tok])+1)
			m.records[tok+":"+zoneID] = append(m.records[tok+":"+zoneID], rec)
			m.created[tok] = append(m.created[tok], rec)
			_ = json.NewEncoder(w).Encode(object{"success": true, "errors": []any{}, "result": rec})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)
	return m, srv
}

func TestCloudflareAccountCRUDAuthAndAudit(t *testing.T) {
	const envTok = "cf-env-secret-9999"
	const tokA = "cf-account-a-secret-1111"
	const tokA2 = "cf-account-a-rotated-2222"
	t.Setenv("CLOUDFLARE_API_TOKEN", envTok)

	f := newFixture(t)
	f.cfg.MailHost = "mx.multi.org"
	f.restart(t)
	t.Cleanup(func() { _ = f.application.Close() })

	cf, srv := newMockMultiCloudflare(t)
	cf.zones[envTok] = []multiCFZone{{ID: "z-env", Name: "env.org"}}
	cf.zones[tokA] = []multiCFZone{{ID: "z-a1", Name: "alpha.org"}, {ID: "z-a2", Name: "alpha2.org"}}
	cf.failTok[tokA2] = true
	f.application.SetCloudflareForTest(srv.URL, srv.Client())

	// Auth checks: anonymous 401, child key 403, temp token 403.
	tmp := f.token(t, boxA)
	f.expect(t, http.MethodGet, "/api/cloudflare/accounts", "", "", http.StatusUnauthorized)
	f.expect(t, http.MethodGet, "/api/cloudflare/accounts", childKey, "", http.StatusForbidden)
	f.expect(t, http.MethodPost, "/api/cloudflare/accounts", childKey, `{"name":"x","token":"abc"}`, http.StatusForbidden)
	f.expect(t, http.MethodPost, "/api/cloudflare/accounts", tmp, `{"name":"x","token":"abc"}`, http.StatusForbidden)

	// Session CSRF enforcement.
	s := f.login(t, masterKey)
	w := f.call(http.MethodPost, "/api/cloudflare/accounts", "", `{"name":"no-csrf","token":"tok"}`, func(r *http.Request) {
		r.AddCookie(s.cookie)
		sameOrigin(r)
	})
	status(t, w, http.StatusForbidden)

	// Validation errors.
	f.expect(t, http.MethodPost, "/api/cloudflare/accounts", masterKey, `{"name":"empty","token":"   "}`, http.StatusBadRequest)
	f.expect(t, http.MethodPost, "/api/cloudflare/accounts", masterKey, `{"name":"bad-dom","token":"valid-tok","domains":"1.2.3.4"}`, http.StatusBadRequest)

	// Create stored account via session + CSRF.
	w = f.call(http.MethodPost, "/api/cloudflare/accounts", "", jsonBody(object{
		"name":    "主号",
		"token":   tokA,
		"domains": "Alpha.ORG., *.sub.alpha2.org",
	}), s.use)
	status(t, w, http.StatusOK)
	excludes(t, w.Body.String(), tokA)
	created := asMap(decode(t, w)["data"])
	idA := required(t, created, "id")
	field(t, created, "token_hint", "****1111")
	field(t, created, "source", "config")
	if got := strings.Join(toStrings(t, created["domains"]), ","); got != "alpha.org,sub.alpha2.org" {
		t.Fatalf("normalized domains=%q", got)
	}
	mode(t, f.path("cloudflare.json"), 0o600)

	// List returns stored account + readonly env account, never plaintext tokens.
	w = f.expect(t, http.MethodGet, "/api/cloudflare/accounts", masterKey, "", http.StatusOK)
	excludes(t, w.Body.String(), tokA, envTok)
	listData := asMap(decode(t, w)["data"])
	field(t, listData, "mail_host", "mx.multi.org")
	if listData["mail_host_ready"] != true {
		t.Fatalf("mail_host_ready=%v", listData["mail_host_ready"])
	}
	rows := listData["accounts"].([]any)
	if len(rows) != 2 {
		t.Fatalf("expected 2 accounts (config + env), got %#v", rows)
	}

	// Test valid account & env account.
	w = f.expect(t, http.MethodPost, "/api/cloudflare/accounts/"+idA+"/test", masterKey, "", http.StatusOK)
	testRes := asMap(decode(t, w)["data"])
	field(t, testRes, "zones_count", 2)
	w = f.expect(t, http.MethodPost, "/api/cloudflare/accounts/env/test", masterKey, "", http.StatusOK)
	field(t, asMap(decode(t, w)["data"]), "zones_count", 1)

	// Env account cannot be modified or deleted.
	f.expect(t, http.MethodPut, "/api/cloudflare/accounts/env", masterKey, `{"enabled":false}`, http.StatusBadRequest)
	f.expect(t, http.MethodDelete, "/api/cloudflare/accounts/env", masterKey, "", http.StatusBadRequest)

	// Update account (rotate token to failing token, verify test fails without leaking token).
	w = f.expect(t, http.MethodPut, "/api/cloudflare/accounts/"+idA, masterKey, jsonBody(object{
		"name":    "主号-新",
		"token":   tokA2,
		"domains": "",
		"enabled": false,
	}), http.StatusOK)
	excludes(t, w.Body.String(), tokA, tokA2)
	updated := asMap(decode(t, w)["data"])
	field(t, updated, "name", "主号-新")
	field(t, updated, "token_hint", "****2222")
	if updated["enabled"] != false || len(toStrings(t, updated["domains"])) != 0 {
		t.Fatalf("updated=%#v", updated)
	}

	w = f.expect(t, http.MethodPost, "/api/cloudflare/accounts/"+idA+"/test", masterKey, "", http.StatusBadGateway)
	excludes(t, w.Body.String(), tokA2)

	// Delete account.
	f.expect(t, http.MethodDelete, "/api/cloudflare/accounts/"+idA, masterKey, "", http.StatusOK)
	f.expect(t, http.MethodDelete, "/api/cloudflare/accounts/"+idA, masterKey, "", http.StatusNotFound)

	// Audit events persisted and contain zero secrets.
	for _, op := range []string{"cloudflare.create", "cloudflare.update", "cloudflare.delete", "cloudflare.test"} {
		audit(t, f, op, "success")
	}
	excludes(t, read(t, f.path(auditFile)), tokA, tokA2, envTok)
}

func TestMultiCloudflareAccountAutoRouting(t *testing.T) {
	const tokA = "cf-tok-account-A-aaaa"
	const tokB = "cf-tok-account-B-bbbb"
	const tokC = "cf-tok-account-C-cccc"
	const envTok = "cf-tok-account-ENV-eeee"
	t.Setenv("CLOUDFLARE_API_TOKEN", envTok)

	f := newFixture(t)
	f.cfg.MailHost = "mx.router.org"
	f.restart(t)
	t.Cleanup(func() { _ = f.application.Close() })

	cf, srv := newMockMultiCloudflare(t)
	cf.zones[tokA] = []multiCFZone{
		{ID: "za-alpha", Name: "alpha.org", Status: "active"},
		{ID: "za-dup", Name: "dup.org", Status: "active"},
		{ID: "za-bound", Name: "bound.org", Status: "active"},
		{ID: "za-mig", Name: "migrated.org", Status: "pending"},
	}
	cf.zones[tokB] = []multiCFZone{
		{ID: "zb-beta", Name: "beta.org", Status: "active"},
		{ID: "zb-dup", Name: "dup.org", Status: "active"},
		{ID: "zb-bound", Name: "bound.org", Status: "active"},
		{ID: "zb-mig", Name: "migrated.org", Status: "active"},
	}
	cf.zones[tokC] = []multiCFZone{
		{ID: "zc-off", Name: "off.org", Status: "active"},
	}
	cf.zones[envTok] = []multiCFZone{
		{ID: "ze-env", Name: "envzone.org", Status: "active"},
	}
	f.application.SetCloudflareForTest(srv.URL, srv.Client())

	createAcc := func(name, tok, domains string, enabled bool) string {
		w := f.expect(t, http.MethodPost, "/api/cloudflare/accounts", masterKey, jsonBody(object{
			"name": name, "token": tok, "domains": domains, "enabled": enabled,
		}), http.StatusOK)
		return required(t, asMap(decode(t, w)["data"]), "id")
	}
	idA := createAcc("账号A", tokA, "", true)
	idB := createAcc("账号B", tokB, "bound.org", true)
	idC := createAcc("停用账号C", tokC, "", false)

	// 1. Batch auto-routing across Account A, Account B, env fallback, bound domain priority,
	//    active-over-pending disambiguation, ambiguous zone detection, and disabled account skip.
	w := f.expect(t, http.MethodPost, "/api/domains", masterKey, jsonBody(object{
		"domains": []string{
			"sub.alpha.org",
			"beta.org",
			"sub.bound.org",
			"migrated.org",
			"envzone.org",
			"dup.org",
			"off.org",
		},
		"check": false,
	}), http.StatusOK)
	excludes(t, w.Body.String(), tokA, tokB, tokC, envTok)
	byDomain := map[string]map[string]any{}
	for _, raw := range asMap(decode(t, w)["data"])["cloudflare_dns"].([]any) {
		row := asMap(raw)
		byDomain[str(row["domain"])] = row
	}

	// sub.alpha.org -> Account A
	if r := byDomain["sub.alpha.org"]; r["status"] != "created" || r["account_id"] != idA || r["account_name"] != "账号A" || r["zone_name"] != "alpha.org" {
		t.Fatalf("sub.alpha.org=%#v", r)
	}
	// beta.org -> Account B
	if r := byDomain["beta.org"]; r["status"] != "created" || r["account_id"] != idB || r["account_name"] != "账号B" {
		t.Fatalf("beta.org=%#v", r)
	}
	// sub.bound.org -> Account B (explicitly bound to bound.org even though A also has bound.org)
	if r := byDomain["sub.bound.org"]; r["status"] != "created" || r["account_id"] != idB || r["zone_id"] != "zb-bound" {
		t.Fatalf("sub.bound.org=%#v", r)
	}
	// migrated.org -> Account B (active zone wins over A's pending zone)
	if r := byDomain["migrated.org"]; r["status"] != "created" || r["account_id"] != idB || r["zone_id"] != "zb-mig" {
		t.Fatalf("migrated.org=%#v", r)
	}
	// envzone.org -> env fallback account
	if r := byDomain["envzone.org"]; r["status"] != "created" || r["account_id"] != "env" {
		t.Fatalf("envzone.org=%#v", r)
	}
	// dup.org -> ambiguous_zone (both A and B have active dup.org, no records created)
	if r := byDomain["dup.org"]; r["status"] != "ambiguous_zone" {
		t.Fatalf("dup.org expected ambiguous_zone, got %#v", r)
	}
	if len(cf.records[tokA+":za-dup"]) != 0 || len(cf.records[tokB+":zb-dup"]) != 0 {
		t.Fatalf("ambiguous_zone must not create records")
	}
	// off.org -> zone_not_found because Account C is disabled
	if r := byDomain["off.org"]; r["status"] != "zone_not_found" {
		t.Fatalf("off.org expected zone_not_found, got %#v", r)
	}

	// 2. Explicit cloudflare_account_id resolves dup.org cleanly to Account A.
	w = f.expect(t, http.MethodPost, "/api/domains", masterKey, jsonBody(object{
		"domain":                "dup.org",
		"cloudflare_account_id": idA,
		"check":                 false,
	}), http.StatusOK)
	cfRows := asMap(decode(t, w)["data"])["cloudflare_dns"].([]any)
	if r := asMap(cfRows[0]); r["status"] != "created" || r["account_id"] != idA || r["zone_id"] != "za-dup" {
		t.Fatalf("explicit account sync=%#v", r)
	}
	if len(cf.records[tokA+":za-dup"]) != 2 || len(cf.records[tokB+":zb-dup"]) != 0 {
		t.Fatalf("expected 2 records on A and 0 on B")
	}

	// 3. Explicit disabled or nonexistent cloudflare_account_id returns 400 and does not touch domains.json.
	before := read(t, f.domains)
	f.expect(t, http.MethodPost, "/api/domains", masterKey, jsonBody(object{
		"domain": "blocked.test", "cloudflare_account_id": idC, "check": false,
	}), http.StatusBadRequest)
	f.expect(t, http.MethodPost, "/api/domains", masterKey, jsonBody(object{
		"domain": "blocked.test", "cloudflare_account_id": "cf_missing", "check": false,
	}), http.StatusBadRequest)
	if read(t, f.domains) != before {
		t.Fatal("invalid cloudflare_account_id modified domains.json")
	}
}
