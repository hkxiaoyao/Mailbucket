package app_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDomainHotAddAuthCSRFAndRateLimit(t *testing.T) {
	t.Run("auth-rejection", func(t *testing.T) {
		f := newFixture(t)
		t.Cleanup(func() { _ = f.application.Close() })
		tmp := f.token(t, boxA)

		for _, tc := range []struct {
			name string
			key  string
			want int
		}{
			{"anonymous", "", http.StatusUnauthorized},
			{"child-key", childKey, http.StatusForbidden},
			{"temp-token", tmp, http.StatusForbidden},
		} {
			t.Run(tc.name, func(t *testing.T) {
				before := read(t, f.domains)
				f.expect(t, http.MethodPost, "/api/domains", tc.key, `{"domain":"new.test","check":false,"dns_sync":false}`, tc.want)
				if read(t, f.domains) != before {
					t.Fatal("domains.json modified by unauthorized request")
				}
			})
		}
	})

	t.Run("session-csrf", func(t *testing.T) {
		f := newFixture(t)
		t.Cleanup(func() { _ = f.application.Close() })
		s := f.login(t, masterKey)

		// Missing CSRF header must be rejected.
		w := f.call(http.MethodPost, "/api/domains", "", `{"domain":"csrf-fail.test","check":false,"dns_sync":false}`, func(r *http.Request) {
			r.AddCookie(s.cookie)
			sameOrigin(r)
		})
		status(t, w, http.StatusForbidden)

		// Valid session + CSRF succeeds.
		w = f.call(http.MethodPost, "/api/domains", "", `{"domain":"csrf-ok.test","check":false,"dns_sync":false}`, s.use)
		status(t, w, http.StatusOK)
		data := asMap(decode(t, w)["data"])
		if got := strings.Join(toStrings(t, data["added"]), ","); got != "csrf-ok.test" {
			t.Fatalf("added=%q", got)
		}
	})

	t.Run("rate-limit", func(t *testing.T) {
		t.Setenv("MAILGO_RATE_CREATE", "2")
		f := newFixture(t)
		t.Cleanup(func() { _ = f.application.Close() })
		body := `{"domain":"rate.test","check":false,"dns_sync":false}`
		f.expect(t, http.MethodPost, "/api/domains", masterKey, body, http.StatusOK)
		f.expect(t, http.MethodPost, "/api/domains", masterKey, body, http.StatusOK)
		limited(t, f.call(http.MethodPost, "/api/domains", masterKey, body))
	})
}

func TestDomainHotAddBatchNormalizeDedupeAndValidation(t *testing.T) {
	t.Setenv("CLOUDFLARE_API_TOKEN", "")
	f := newFixture(t)
	t.Cleanup(func() { _ = f.application.Close() })

	// 1. Single domain input with whitespace, uppercase, trailing dot, and *. prefix.
	w := f.expect(t, http.MethodPost, "/api/domains", masterKey, `{"domain":"  *.Single.TEST.  ","check":false,"dns_sync":false}`, http.StatusOK)
	data := asMap(decode(t, w)["data"])
	if got := strings.Join(toStrings(t, data["added"]), ","); got != "single.test" {
		t.Fatalf("single added=%q", got)
	}
	if data["restart_required"] != false {
		t.Fatalf("restart_required=%v", data["restart_required"])
	}

	// 2. Array input with duplicates, existing, and invalid items (URL, IP, wildcard, malformed).
	arrayBody := jsonBody(object{
		"domains": []string{
			"Alpha.Test.",
			"*.alpha.test",
			"example.com",
			"https://bad.example.com",
			"http://bad.example.com/path",
			"1.2.3.4",
			"127.0.0.1",
			"::1",
			"999.999.999.999",
			"*.*.wild.test",
			"a.*.wild.test",
			"*wild.test",
			"localhost",
			"a..b.test",
			"-bad.test",
			"bad-.test",
			"bad.test..",
			"beta.test",
		},
		"check":    false,
		"dns_sync": false,
	})
	w = f.expect(t, http.MethodPost, "/api/domains", masterKey, arrayBody, http.StatusOK)
	data = asMap(decode(t, w)["data"])
	if got := strings.Join(toStrings(t, data["added"]), ","); got != "alpha.test,beta.test" {
		t.Fatalf("array added=%q", got)
	}
	if got := strings.Join(toStrings(t, data["existing"]), ","); got != "example.com" {
		t.Fatalf("array existing=%q", got)
	}
	inv := toStrings(t, data["invalid"])
	if len(inv) != 14 {
		t.Fatalf("expected 14 invalid items, got %d: %#v", len(inv), inv)
	}
	if cf, ok := data["cloudflare_dns"].([]any); !ok || len(cf) != 0 {
		t.Fatalf("dns_sync=false should return empty cloudflare_dns, got %#v", data["cloudflare_dns"])
	}

	// 3. Text input separated by commas, spaces, and newlines.
	textBody := jsonBody(object{
		"text":     "gamma.test, DELTA.TEST.\n  *.epsilon.test   gamma.test\nbad..host",
		"check":    false,
		"dns_sync": false,
	})
	w = f.expect(t, http.MethodPost, "/api/domains", masterKey, textBody, http.StatusOK)
	data = asMap(decode(t, w)["data"])
	if got := strings.Join(toStrings(t, data["added"]), ","); got != "gamma.test,delta.test,epsilon.test" {
		t.Fatalf("text added=%q", got)
	}
	if got := strings.Join(toStrings(t, data["invalid"]), ","); got != "bad..host" {
		t.Fatalf("text invalid=%q", got)
	}

	// 4. All-invalid request returns 400 with invalid list and does not modify domains.json.
	before := read(t, f.domains)
	w = f.expect(t, http.MethodPost, "/api/domains", masterKey, `{"domains":["https://x.com","1.2.3.4","*.*.x.com"],"check":false,"dns_sync":false}`, http.StatusBadRequest)
	errBody := decode(t, w)
	if errBody["ok"] != false {
		t.Fatalf("expected ok=false: %#v", errBody)
	}
	if got := strings.Join(toStrings(t, errBody["invalid"]), ","); got != "https://x.com,1.2.3.4,*.*.x.com" {
		t.Fatalf("400 invalid=%q", got)
	}
	if read(t, f.domains) != before {
		t.Fatal("all-invalid request modified domains.json")
	}

	// 5. Empty input returns 400.
	f.expect(t, http.MethodPost, "/api/domains", masterKey, `{"text":"   \n, "}`, http.StatusBadRequest)

	// 6. Over 200 items returns 400.
	tooMany := make([]string, 201)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("d%d.limit.test", i)
	}
	f.expect(t, http.MethodPost, "/api/domains", masterKey, jsonBody(object{"domains": tooMany, "check": false, "dns_sync": false}), http.StatusBadRequest)
}

func TestDomainHotAddImmediateVisibilityIdempotencyMetadataPurgeAndAudit(t *testing.T) {
	t.Setenv("CLOUDFLARE_API_TOKEN", "")
	f := newFixture(t)
	t.Cleanup(func() { _ = f.application.Close() })

	// Add an unknown custom field to domains.json to verify preservation.
	var meta map[string]any
	if err := readJSONFile(f.domains, &meta); err != nil {
		t.Fatal(err)
	}
	meta["custom_extra"] = map[string]any{"owner": "ops", "tier": 2}
	mustWriteJSON(t, f.domains, meta)

	// Hot-add a brand-new domain plus an existing disabled domain (disabled.test).
	w := f.expect(t, http.MethodPost, "/api/domains", masterKey, `{"domains":["hot.test","disabled.test"],"check":false,"dns_sync":false}`, http.StatusOK)
	data := asMap(decode(t, w)["data"])
	if got := strings.Join(toStrings(t, data["added"]), ","); got != "hot.test" {
		t.Fatalf("added=%q", got)
	}
	if got := strings.Join(toStrings(t, data["existing"]), ","); got != "disabled.test" {
		t.Fatalf("existing=%q", got)
	}
	if !containsSlice(toStrings(t, data["domains"]), "hot.test") {
		t.Fatalf("domains response missing hot.test: %#v", data["domains"])
	}

	// Verify domains.json directly: hot.test added to domains & enabled, NOT sending;
	// disabled.test re-enabled; unknown fields preserved.
	var disk map[string]any
	if err := readJSONFile(f.domains, &disk); err != nil {
		t.Fatal(err)
	}
	if !containsSlice(toStrings(t, disk["domains"]), "hot.test") || !containsSlice(toStrings(t, disk["enabled"]), "hot.test") {
		t.Fatalf("hot.test not in domains/enabled: %#v", disk)
	}
	if containsSlice(toStrings(t, disk["sending"]), "hot.test") || containsSlice(toStrings(t, disk["sending"]), "disabled.test") {
		t.Fatalf("new/re-enabled domain must not be in sending: %#v", disk["sending"])
	}
	if !containsSlice(toStrings(t, disk["enabled"]), "disabled.test") {
		t.Fatalf("disabled.test was not re-enabled: %#v", disk["enabled"])
	}
	if disk["note"] != "fixture metadata must survive" {
		t.Fatalf("note lost: %#v", disk)
	}
	if extra := asMap(disk["custom_extra"]); extra["owner"] != "ops" {
		t.Fatalf("custom_extra lost: %#v", disk["custom_extra"])
	}

	// Immediately visible in /api/domains/status without restart; unverified by default.
	statusResp := decode(t, f.expect(t, http.MethodGet, "/api/domains/status", masterKey, "", http.StatusOK))
	foundHot := false
	foundDisabled := false
	for _, raw := range statusResp["data"].([]any) {
		row := asMap(raw)
		if row["domain"] == "hot.test" {
			foundHot = true
			if row["enabled"] != true || row["sending"] != false || row["verified"] != false || row["pending"] != true {
				t.Fatalf("unexpected hot.test status row: %#v", row)
			}
		}
		if row["domain"] == "disabled.test" {
			foundDisabled = true
			if row["enabled"] != true {
				t.Fatalf("disabled.test not enabled in status: %#v", row)
			}
		}
	}
	if !foundHot || !foundDisabled {
		t.Fatalf("hot.test (%v) or disabled.test (%v) missing from status", foundHot, foundDisabled)
	}

	// New domain must NOT bypass TXT verification.
	excludes(t, f.public(t), "hot.test")
	f.expect(t, http.MethodPost, accounts, masterKey, `{"localPart":"user","domain":"hot.test"}`, http.StatusBadRequest)

	// Complete MX + TXT verification WITHOUT restarting, then immediately create address!
	checked := make(chan struct{}, 1)
	f.application.SetMXLookupForTest(func(domain string) ([]string, error) {
		if domain == "hot.test" || domain == "*.hot.test" {
			select {
			case checked <- struct{}{}:
			default:
			}
		}
		return []string{"10 mail.example.com."}, nil
	})
	// Re-adding hot.test is idempotent and triggers async MX check when check!=false.
	w = f.expect(t, http.MethodPost, "/api/domains", masterKey, `{"domain":"hot.test","dns_sync":false}`, http.StatusOK)
	data = asMap(decode(t, w)["data"])
	if len(toStrings(t, data["added"])) != 0 || strings.Join(toStrings(t, data["existing"]), ",") != "hot.test" {
		t.Fatalf("idempotent re-add mismatch: %#v", data)
	}
	select {
	case <-checked:
	case <-time.After(3 * time.Second):
		t.Fatal("async health check was not triggered")
	}
	// Wait until health file reflects hot.test mx_ok=true.
	deadline := time.Now().Add(3 * time.Second)
	for {
		var h map[string]any
		if readJSONFile(f.health, &h) == nil {
			if row := asMap(asMap(h["results"])["hot.test"]); row["mx_ok"] == true {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("domain_health.json not updated for hot.test")
		}
		time.Sleep(20 * time.Millisecond)
	}
	v := challenge(t, f, "/api/domains/hot.test")
	f.txt(t, func(string) ([]string, error) { return []string{v}, nil })
	f.expect(t, http.MethodPost, "/api/domains/hot.test/verify", masterKey, "", http.StatusOK)
	created := f.data(t, http.MethodPost, accounts, masterKey, `{"localPart":"live","domain":"hot.test"}`, http.StatusCreated)
	field(t, created, "address", "live@hot.test")

	// Purge semantics: deleting example.com and re-adding must NOT resurrect old token/address/proof.
	tok := f.token(t, boxA)
	f.expect(t, http.MethodDelete, domainAPI, masterKey, "", http.StatusOK)
	f.expect(t, http.MethodPost, "/api/domains", masterKey, `{"domain":"example.com","check":false,"dns_sync":false}`, http.StatusOK)
	f.expect(t, http.MethodGet, me, tok, "", http.StatusUnauthorized)
	excludes(t, read(t, f.path("addresses.json")), boxA)
	excludes(t, read(t, f.path("revocations.json")), boxA)
	excludes(t, f.public(t), "example.com")

	// Audit log recorded domain.add events (success and failure).
	f.expect(t, http.MethodPost, "/api/domains", childKey, `{"domain":"denied.test","check":false,"dns_sync":false}`, http.StatusForbidden)
	audit(t, f, "domain.add", "success")
	audit(t, f, "domain.add", "failure")
}

func TestDomainHotAddConcurrentWithToggle(t *testing.T) {
	t.Setenv("CLOUDFLARE_API_TOKEN", "")
	t.Setenv("MAILGO_RATE_CREATE", "100")
	f := newFixture(t)
	t.Cleanup(func() { _ = f.application.Close() })

	var wg sync.WaitGroup
	errs := make(chan string, 30)
	for i := range 10 {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			body := fmt.Sprintf(`{"domain":"c%d.conc.test","check":false,"dns_sync":false}`, idx)
			w := f.call(http.MethodPost, "/api/domains", masterKey, body)
			if w.Code != http.StatusOK {
				errs <- fmt.Sprintf("add c%d status=%d body=%s", idx, w.Code, w.Body.String())
			}
		}(i)
		go func(idx int) {
			defer wg.Done()
			body := fmt.Sprintf(`{"enabled":%v}`, idx%2 == 0)
			w := f.call(http.MethodPut, "/api/domains/example.net", masterKey, body)
			if w.Code != http.StatusOK {
				errs <- fmt.Sprintf("toggle %d status=%d body=%s", idx, w.Code, w.Body.String())
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
	var disk map[string]any
	if err := readJSONFile(f.domains, &disk); err != nil {
		t.Fatal(err)
	}
	all := toStrings(t, disk["domains"])
	for i := range 10 {
		name := fmt.Sprintf("c%d.conc.test", i)
		if !containsSlice(all, name) {
			t.Errorf("lost concurrent update for %s: %#v", name, all)
		}
	}
}

type mockCFRecord struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Name     string `json:"name"`
	Content  string `json:"content"`
	Priority int    `json:"priority"`
	TTL      int    `json:"ttl"`
}

type mockCloudflare struct {
	mu      sync.Mutex
	token   string
	zones   map[string]string         // zoneName -> zoneID
	records map[string][]mockCFRecord // zoneID -> records
	created []mockCFRecord
	queries []string
	failOn  string // zoneName or path substring to return 500
}

func newMockCloudflare(t *testing.T, token string) (*mockCloudflare, *httptest.Server) {
	t.Helper()
	m := &mockCloudflare{
		token:   token,
		zones:   map[string]string{},
		records: map[string][]mockCFRecord{},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.queries = append(m.queries, r.Method+" "+r.URL.RequestURI())
		if r.Header.Get("Authorization") != "Bearer "+m.token {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(object{"success": false, "errors": []object{{"code": 10000, "message": "Authentication error"}}})
			return
		}
		if m.failOn != "" && strings.Contains(r.URL.RequestURI(), m.failOn) {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(object{"success": false, "errors": []object{{"code": 5000, "message": "upstream cf failure"}}})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			name := strings.ToLower(r.URL.Query().Get("name"))
			res := []object{}
			if id, ok := m.zones[name]; ok {
				res = append(res, object{"id": id, "name": name, "status": "active"})
			}
			_ = json.NewEncoder(w).Encode(object{"success": true, "errors": []any{}, "result": res})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/zones/") && strings.HasSuffix(r.URL.Path, "/dns_records"):
			zoneID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/zones/"), "/dns_records")
			typ := strings.ToUpper(r.URL.Query().Get("type"))
			name := strings.ToLower(r.URL.Query().Get("name"))
			res := []mockCFRecord{}
			for _, rec := range m.records[zoneID] {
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
			rec.ID = fmt.Sprintf("rec-%d", len(m.created)+1)
			m.records[zoneID] = append(m.records[zoneID], rec)
			m.created = append(m.created, rec)
			_ = json.NewEncoder(w).Encode(object{"success": true, "errors": []any{}, "result": rec})
		default:
			t.Errorf("unexpected cloudflare mutation or path: %s %s", r.Method, r.URL.RequestURI())
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)
	return m, srv
}

func TestCloudflareDNSSync(t *testing.T) {
	t.Run("skipped-no-token", func(t *testing.T) {
		t.Setenv("CLOUDFLARE_API_TOKEN", "")
		f := newFixture(t)
		f.cfg.MailHost = "mx.mybucket.org"
		f.restart(t)
		t.Cleanup(func() { _ = f.application.Close() })

		cf, srv := newMockCloudflare(t, "secret-cf-token")
		f.application.SetCloudflareForTest(srv.URL, srv.Client())

		// Passing a token in request body must be completely ignored.
		w := f.expect(t, http.MethodPost, "/api/domains", masterKey, `{"domain":"notoken.test","cloudflare_api_token":"injected","token":"injected","check":false}`, http.StatusOK)
		data := asMap(decode(t, w)["data"])
		cfRows := data["cloudflare_dns"].([]any)
		if len(cfRows) != 1 || asMap(cfRows[0])["status"] != "skipped_no_token" {
			t.Fatalf("expected skipped_no_token, got %#v", cfRows)
		}
		if len(cf.queries) != 0 {
			t.Fatalf("expected 0 cloudflare calls, got %#v", cf.queries)
		}
		recs := data["dns_records"].([]any)
		if len(recs) != 1 {
			t.Fatalf("expected manual dns_records, got %#v", recs)
		}
		rec := asMap(recs[0])
		if got := strings.Join(toStrings(t, rec["mx"]), ","); got != "notoken.test MX 10 mx.mybucket.org" {
			t.Fatalf("manual mx=%q", got)
		}
		if got := strings.Join(toStrings(t, rec["wildcard_mx"]), ","); got != "*.notoken.test MX 10 mx.mybucket.org" {
			t.Fatalf("manual wildcard_mx=%q", got)
		}
	})

	t.Run("skipped-mail-host", func(t *testing.T) {
		t.Setenv("CLOUDFLARE_API_TOKEN", "secret-cf-token")
		f := newFixture(t) // default MailHost is mail.example.com
		t.Cleanup(func() { _ = f.application.Close() })

		cf, srv := newMockCloudflare(t, "secret-cf-token")
		f.application.SetCloudflareForTest(srv.URL, srv.Client())

		w := f.expect(t, http.MethodPost, "/api/domains", masterKey, `{"domain":"defaultmail.test","check":false}`, http.StatusOK)
		data := asMap(decode(t, w)["data"])
		cfRows := data["cloudflare_dns"].([]any)
		if len(cfRows) != 1 || asMap(cfRows[0])["status"] != "skipped_mail_host" {
			t.Fatalf("expected skipped_mail_host, got %#v", cfRows)
		}
		if len(cf.queries) != 0 {
			t.Fatalf("expected 0 cloudflare calls, got %#v", cf.queries)
		}
		if len(data["dns_records"].([]any)) != 1 {
			t.Fatalf("expected manual dns_records, got %#v", data["dns_records"])
		}
	})

	t.Run("zone-subdomain-create-exists-conflict-notfound-error", func(t *testing.T) {
		const token = "cf-super-secret-token-xyz"
		t.Setenv("CLOUDFLARE_API_TOKEN", token)
		f := newFixture(t)
		f.cfg.MailHost = "mx.realmail.org"
		f.restart(t)
		t.Cleanup(func() { _ = f.application.Close() })

		cf, srv := newMockCloudflare(t, token)
		cf.zones["parent.org"] = "zone-parent"
		cf.zones["existing.org"] = "zone-existing"
		cf.zones["conflict.org"] = "zone-conflict"
		cf.zones["wildconflict.org"] = "zone-wildconflict"
		cf.zones["broken.org"] = "zone-broken"
		cf.records["zone-existing"] = []mockCFRecord{
			{ID: "e1", Type: "MX", Name: "existing.org", Content: "mx.realmail.org.", Priority: 10, TTL: 300},
			{ID: "e2", Type: "MX", Name: "*.existing.org", Content: "MX.REALMAIL.ORG", Priority: 10, TTL: 300},
		}
		cf.records["zone-conflict"] = []mockCFRecord{
			{ID: "c1", Type: "MX", Name: "conflict.org", Content: "aspmx.l.google.com", Priority: 1, TTL: 300},
		}
		cf.records["zone-wildconflict"] = []mockCFRecord{
			{ID: "w1", Type: "MX", Name: "*.wildconflict.org", Content: "other.mx.net", Priority: 20, TTL: 300},
		}
		cf.failOn = "zone-broken"
		f.application.SetCloudflareForTest(srv.URL, srv.Client())

		body := jsonBody(object{
			"domains": []string{
				"deep.sub.parent.org",
				"existing.org",
				"conflict.org",
				"wildconflict.org",
				"missing.zone.test",
				"broken.org",
			},
			"check": false,
		})
		w := f.expect(t, http.MethodPost, "/api/domains", masterKey, body, http.StatusOK)
		excludes(t, w.Body.String(), token)
		data := asMap(decode(t, w)["data"])
		byDomain := map[string]map[string]any{}
		for _, raw := range data["cloudflare_dns"].([]any) {
			row := asMap(raw)
			byDomain[str(row["domain"])] = row
		}

		// 1. Subdomain walked up deep.sub.parent.org -> sub.parent.org -> parent.org and created both MX records.
		sub := byDomain["deep.sub.parent.org"]
		if sub["status"] != "created" || sub["zone_id"] != "zone-parent" || sub["zone_name"] != "parent.org" || sub["mx"] != "created" || sub["wildcard_mx"] != "created" {
			t.Fatalf("subdomain create result=%#v", sub)
		}
		if len(cf.created) != 2 {
			t.Fatalf("expected exactly 2 created records across all domains, got %#v", cf.created)
		}
		for _, rec := range cf.created {
			if rec.Type != "MX" || rec.Content != "mx.realmail.org" || rec.Priority != 10 || rec.TTL != 300 {
				t.Fatalf("unexpected created MX record: %#v", rec)
			}
		}
		if cf.created[0].Name != "deep.sub.parent.org" || cf.created[1].Name != "*.deep.sub.parent.org" {
			t.Fatalf("unexpected created MX names: %#v", cf.created)
		}

		// 2. Existing MX records reported exists without creating duplicates.
		ex := byDomain["existing.org"]
		if ex["status"] != "exists" || ex["mx"] != "exists" || ex["wildcard_mx"] != "exists" {
			t.Fatalf("existing result=%#v", ex)
		}

		// 3. Root and wildcard conflicts reported conflict and NEVER modified or created records.
		if c := byDomain["conflict.org"]; c["status"] != "conflict" || c["mx"] != "conflict" {
			t.Fatalf("conflict result=%#v", c)
		}
		if len(cf.records["zone-conflict"]) != 1 || cf.records["zone-conflict"][0].Content != "aspmx.l.google.com" {
			t.Fatalf("conflict records modified: %#v", cf.records["zone-conflict"])
		}
		if wc := byDomain["wildconflict.org"]; wc["status"] != "conflict" || wc["wildcard_mx"] != "conflict" {
			t.Fatalf("wildconflict result=%#v", wc)
		}
		if len(cf.records["zone-wildconflict"]) != 1 || cf.records["zone-wildconflict"][0].Content != "other.mx.net" {
			t.Fatalf("wildconflict records modified: %#v", cf.records["zone-wildconflict"])
		}

		// 4. Missing zone reported zone_not_found.
		if nf := byDomain["missing.zone.test"]; nf["status"] != "zone_not_found" {
			t.Fatalf("zone_not_found result=%#v", nf)
		}

		// 5. Upstream API failure reported error without leaking token.
		if br := byDomain["broken.org"]; br["status"] != "error" || str(br["error"]) == "" {
			t.Fatalf("error result=%#v", br)
		}

		// 6. Calling again on deep.sub.parent.org is now idempotent exists!
		w2 := f.expect(t, http.MethodPost, "/api/domains", masterKey, `{"domain":"deep.sub.parent.org","check":false}`, http.StatusOK)
		cfRows2 := asMap(decode(t, w2)["data"])["cloudflare_dns"].([]any)
		if asMap(cfRows2[0])["status"] != "exists" {
			t.Fatalf("re-sync expected exists, got %#v", cfRows2)
		}
		if len(cf.created) != 2 {
			t.Fatalf("re-sync should not create duplicate records, got %d", len(cf.created))
		}
	})
}

func containsSlice(xs []string, target string) bool {
	for _, x := range xs {
		if x == target {
			return true
		}
	}
	return false
}
