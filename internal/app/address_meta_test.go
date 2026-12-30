package app_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAddressRetentionExpiryNeverExpireAndTagsValidation(t *testing.T) {
	t.Setenv("MAILGO_RATE_CREATE", "100")
	f := newFixture(t)
	now := f.clock(t)
	t.Cleanup(func() { _ = f.application.Close() })

	// 1. Tag, label, and expires_in validation errors.
	f.expect(t, http.MethodPost, accounts, masterKey, `{"domain":"example.com","tags":"not-array"}`, http.StatusBadRequest)
	f.expect(t, http.MethodPost, accounts, masterKey, `{"domain":"example.com","tags":[""]}`, http.StatusBadRequest)
	f.expect(t, http.MethodPost, accounts, masterKey, `{"domain":"example.com","tags":["this-tag-is-definitely-longer-than-twenty-four-chars"]}`, http.StatusBadRequest)
	tooManyTags := make([]string, 11)
	for i := range tooManyTags {
		tooManyTags[i] = fmt.Sprintf("t%d", i)
	}
	f.expect(t, http.MethodPost, accounts, masterKey, jsonBody(object{"domain": "example.com", "tags": tooManyTags}), http.StatusBadRequest)
	f.expect(t, http.MethodPost, accounts, masterKey, jsonBody(object{"domain": "example.com", "label": strings.Repeat("a", 101)}), http.StatusBadRequest)
	f.expect(t, http.MethodPost, accounts, masterKey, `{"domain":"example.com","expires_in":-2}`, http.StatusBadRequest)

	// 2. Create short-lived address (expires_in=60s) and never-expire address (expires_in=0, test-like name).
	shortData := f.data(t, http.MethodPost, accounts, masterKey, jsonBody(object{
		"localPart": "short1", "domain": "example.com",
		"expires_in": 60, "label": "短期测试", "tags": []string{"signup", "temp"},
	}), http.StatusCreated)
	shortTok := required(t, shortData, "token")
	field(t, shortData, "label", "短期测试")
	required(t, shortData, "address_expires_at")
	if shortData["never_expire"] != false {
		t.Fatalf("expected never_expire=false, got %#v", shortData)
	}

	pinData := f.data(t, http.MethodPost, accounts, masterKey, jsonBody(object{
		"localPart": "test-keep", "domain": "example.com",
		"expires_in": 0, "label": "核心账号", "tags": []string{"vip", "primary"},
	}), http.StatusCreated)
	pinTok := required(t, pinData, "token")
	if pinData["never_expire"] != true {
		t.Fatalf("expected never_expire=true, got %#v", pinData)
	}

	// Verify both tokens work before expiry.
	f.expect(t, http.MethodGet, me, shortTok, "", http.StatusOK)
	f.expect(t, http.MethodGet, me, pinTok, "", http.StatusOK)

	// 3. Global test cleanup MUST NOT delete the never_expire (pinned) address even if named test-keep!
	wClean := f.expect(t, http.MethodPost, "/api/history/cleanup", masterKey, `{"scope":"test"}`, http.StatusOK)
	_ = wClean
	wList := f.expect(t, http.MethodGet, "/api/history/mailboxes?include_test=1&tag=vip&pinned=1", masterKey, "", http.StatusOK)
	items := asMap(decode(t, wList)["data"])["items"].([]any)
	if len(items) != 1 || asMap(items[0])["address"] != "test-keep@example.com" {
		t.Fatalf("pinned address was lost or tag/pinned filter failed: %#v", items)
	}
	pinID := required(t, asMap(items[0]), "id")

	// Update label & tags via PATCH /api/history/mailboxes/{id}.
	wPatch := f.expect(t, http.MethodPatch, "/api/history/mailboxes/"+pinID, masterKey, `{"label":"已更新备注","tags":["vip","updated"],"never_expire":true}`, http.StatusOK)
	patched := asMap(decode(t, wPatch)["data"])
	field(t, patched, "label", "已更新备注")
	if got := strings.Join(toStrings(t, patched["tags"]), ","); got != "vip,updated" {
		t.Fatalf("patched tags=%q", got)
	}

	// 4. Advance clock past 60s -> expiry cycle purges short1@example.com (upstream + token + ledger)
	//    while test-keep@example.com remains untouched!
	*now = now.Add(65 * time.Second)
	cleaned := f.application.RunAddressExpiryCycleForTest()
	if cleaned != 1 {
		t.Fatalf("expected 1 expired address cleaned, got %d", cleaned)
	}
	f.expect(t, http.MethodGet, me, shortTok, "", http.StatusUnauthorized)
	excludes(t, read(t, f.path("addresses.json")), "short1@example.com")
	f.expect(t, http.MethodGet, me, pinTok, "", http.StatusOK)
	containsAll(t, read(t, f.path("addresses.json")), "test-keep@example.com")
}

func TestBatchAccountCreatePartialFailureAndLimit(t *testing.T) {
	t.Setenv("MAILGO_RATE_CREATE", "100")
	f := newFixture(t)
	t.Cleanup(func() { _ = f.application.Close() })

	// Auth & limit checks.
	f.expect(t, http.MethodPost, "/v1/accounts/batch", "", `{"items":[{"domain":"example.com"}]}`, http.StatusUnauthorized)
	tmp := f.token(t, boxA)
	f.expect(t, http.MethodPost, "/v1/accounts/batch", tmp, `{"items":[{"domain":"example.com"}]}`, http.StatusForbidden)
	f.expect(t, http.MethodPost, "/v1/accounts/batch", masterKey, `{"items":[]}`, http.StatusBadRequest)

	over := make([]object, 101)
	for i := range over {
		over[i] = object{"domain": "example.com"}
	}
	wOver := f.expect(t, http.MethodPost, "/v1/accounts/batch", masterKey, jsonBody(object{"items": over}), http.StatusBadRequest)
	field(t, decode(t, wOver), "errorCode", "too_many_items")

	// Partial failure batch: 2 succeed, 2 fail (invalid tag + bad localPart).
	w := f.expect(t, http.MethodPost, "/v1/accounts/batch", masterKey, jsonBody(object{
		"items": []object{
			{"localPart": "b1", "domain": "example.com", "label": "batch-1", "tags": []string{"ok"}, "expires_in": -1},
			{"localPart": "b2", "domain": "example.com", "tags": []string{""}},
			{"localPart": "bad+local", "domain": "example.com"},
			{"localPart": "b4", "domain": "example.net", "expires_in": 300},
		},
	}), http.StatusOK)
	data := asMap(decode(t, w)["data"])
	field(t, data, "total", 4)
	field(t, data, "created", 2)
	field(t, data, "failed", 2)
	results := data["results"].([]any)
	if len(results) != 4 {
		t.Fatalf("expected 4 results, got %d", len(results))
	}
	r0 := asMap(results[0])
	r1 := asMap(results[1])
	r2 := asMap(results[2])
	r3 := asMap(results[3])
	if r0["ok"] != true || asMap(r0["data"])["address"] != "b1@example.com" || asMap(r0["data"])["never_expire"] != true {
		t.Fatalf("r0=%#v", r0)
	}
	if r1["ok"] != false || r1["errorCode"] != "bad_tags" {
		t.Fatalf("r1=%#v", r1)
	}
	if r2["ok"] != false || r2["errorCode"] != "bad_local" {
		t.Fatalf("r2=%#v", r2)
	}
	if r3["ok"] != true || asMap(r3["data"])["address"] != "b4@example.net" || str(asMap(r3["data"])["address_expires_at"]) == "" {
		t.Fatalf("r3=%#v", r3)
	}
}
