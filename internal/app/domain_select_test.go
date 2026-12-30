package app_test

import (
	"net/http"
	"strings"
	"testing"
)

func TestDomainSmartSelectionStrategiesAndPlatformAvoidance(t *testing.T) {
	t.Setenv("MAILGO_RATE_CREATE", "100")
	f := newFixture(t)
	t.Cleanup(func() { _ = f.application.Close() })

	// 1. Platform marking permission checks + audit log.
	f.expect(t, http.MethodPut, "/api/domains/platforms", "", `{"domain":"example.com","blocked_platforms":["chatgpt"]}`, http.StatusUnauthorized)
	f.expect(t, http.MethodPut, "/api/domains/platforms", childKey, `{"domain":"example.com","blocked_platforms":["chatgpt"]}`, http.StatusForbidden)
	w := f.expect(t, http.MethodPut, "/api/domains/platforms", masterKey, `{"domain":"example.com","blocked_platforms":["ChatGPT","openai"]}`, http.StatusOK)
	data := asMap(decode(t, w)["data"])
	if got := strings.Join(toStrings(t, data["blocked_platforms"]), ","); got != "chatgpt,openai" {
		t.Fatalf("blocked_platforms=%q", got)
	}
	audit(t, f, "domain.platforms", "success")

	// 2. Platform avoidance: example.com is blocked for chatgpt -> must pick example.net!
	for i := range 3 {
		_ = i
		d := f.data(t, http.MethodPost, accounts, masterKey, `{"platform":"ChatGPT"}`, http.StatusCreated)
		field(t, d, "domain", "example.net")
		sel := asMap(d["selection"])
		field(t, sel, "strategy", "least_used")
		field(t, sel, "candidates", 1)
		field(t, sel, "platform", "chatgpt")
		field(t, sel, "selected_domain", "example.net")
	}

	// 3. Explicit domain still works unchanged even if platform is passed.
	d := f.data(t, http.MethodPost, accounts, masterKey, `{"domain":"example.com","platform":"chatgpt"}`, http.StatusCreated)
	field(t, d, "domain", "example.com")
	field(t, asMap(d["selection"]), "strategy", "explicit")

	// 4. All active domains blocked for platform -> explicit error, NEVER silently pick blocked domain!
	f.expect(t, http.MethodPut, "/api/domains/example.net", masterKey, `{"blocked_platforms":["chatgpt"]}`, http.StatusOK)
	wErr := f.expect(t, http.MethodPost, accounts, masterKey, `{"platform":"chatgpt"}`, http.StatusBadRequest)
	field(t, decode(t, wErr), "errorCode", "no_available_domain_for_platform")

	// Clear platform blocks so both example.com and example.net are eligible.
	f.expect(t, http.MethodPut, "/api/domains/platforms", masterKey, `{"domain":"example.com","blocked_platforms":[]}`, http.StatusOK)
	f.expect(t, http.MethodPut, "/api/domains/platforms", masterKey, `{"domain":"example.net","blocked_platforms":[]}`, http.StatusOK)

	// 5. least_used strategy picks the domain with fewer accounts_created!
	// Currently example.net has 3 accounts_created and example.com has 1 -> least_used must pick example.com twice!
	for range 2 {
		d = f.data(t, http.MethodPost, accounts, masterKey, `{"strategy":"least_used"}`, http.StatusCreated)
		field(t, d, "domain", "example.com")
		field(t, asMap(d["selection"]), "strategy", "least_used")
		field(t, asMap(d["selection"]), "candidates", 2)
	}

	// 6. round_robin strategy alternates across candidates.
	rr1 := str(f.data(t, http.MethodPost, accounts, masterKey, `{"strategy":"round_robin"}`, http.StatusCreated)["domain"])
	rr2 := str(f.data(t, http.MethodPost, accounts, masterKey, `{"strategy":"round_robin"}`, http.StatusCreated)["domain"])
	rr3 := str(f.data(t, http.MethodPost, accounts, masterKey, `{"strategy":"round_robin"}`, http.StatusCreated)["domain"])
	if rr1 == rr2 || rr1 != rr3 {
		t.Fatalf("round_robin did not alternate: %q, %q, %q", rr1, rr2, rr3)
	}

	// 7. random strategy selects valid candidate & rejects invalid strategy.
	dRand := f.data(t, http.MethodPost, accounts, masterKey, `{"strategy":"random"}`, http.StatusCreated)
	field(t, asMap(dRand["selection"]), "strategy", "random")
	dom := str(dRand["domain"])
	if dom != "example.com" && dom != "example.net" {
		t.Fatalf("random picked unexpected domain %q", dom)
	}
	wBad := f.expect(t, http.MethodPost, accounts, masterKey, `{"strategy":"bogus"}`, http.StatusBadRequest)
	field(t, decode(t, wBad), "errorCode", "bad_strategy")
}

func TestDomainStatsPersistenceAcrossRestart(t *testing.T) {
	f := newFixture(t)
	t.Cleanup(func() { _ = f.application.Close() })

	// Create 2 accounts on example.com and receive 2 messages on one of them.
	f.data(t, http.MethodPost, accounts, masterKey, `{"localPart":"s1","domain":"example.com"}`, http.StatusCreated)
	f.data(t, http.MethodPost, accounts, masterKey, `{"localPart":"s2","domain":"example.com"}`, http.StatusCreated)
	f.seedMailbox("s1@example.com", []map[string]any{
		messageFixture(101, 1_700_000_001_000, "Hello 1", "a@sender.org", "code 1111"),
		messageFixture(102, 1_700_000_002_000, "Hello 2", "b@sender.org", "code 2222"),
	})
	// Listing twice must NOT double-count messages_received!
	f.expect(t, http.MethodGet, msgPath("", "s1@example.com"), masterKey, "", http.StatusOK)
	f.expect(t, http.MethodGet, msgPath("", "s1@example.com"), masterKey, "", http.StatusOK)

	// Restart app to prove stats survive restart!
	f.restart(t)
	w := f.expect(t, http.MethodGet, "/api/domains/status", masterKey, "", http.StatusOK)
	rows := decode(t, w)["data"].([]any)
	found := false
	for _, raw := range rows {
		row := asMap(raw)
		if row["domain"] == "example.com" {
			found = true
			st := asMap(row["stats"])
			field(t, st, "accounts_created", 2)
			field(t, st, "messages_received", 2)
			required(t, st, "last_used_at")
		}
	}
	if !found {
		t.Fatal("example.com missing from /api/domains/status")
	}
}
