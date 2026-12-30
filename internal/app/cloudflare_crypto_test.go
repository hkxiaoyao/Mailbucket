package app_test

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"testing"
)

func TestCloudflareTokenEncryptionMigrationRekeyAndNoLeak(t *testing.T) {
	const token1 = "cf-secret-plain-token-1111"
	const token2 = "cf-secret-plain-token-2222"
	const envTok = "cf-secret-env-only-3333"
	const newMaster = "rotated-master-key-999"

	var logs bytes.Buffer
	oldLog := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(oldLog)

	t.Run("encrypt-roundtrip-unique-nonce-and-env-not-persisted", func(t *testing.T) {
		t.Setenv("CLOUDFLARE_API_TOKEN", envTok)
		f := newFixture(t)
		f.cfg.MailHost = "mx.enc.org"
		f.restart(t)
		t.Cleanup(func() { _ = f.application.Close() })

		cf, srv := newMockMultiCloudflare(t)
		cf.zones[token1] = []multiCFZone{{ID: "z1", Name: "enc1.org"}}
		f.application.SetCloudflareForTest(srv.URL, srv.Client())

		// Create two accounts with the SAME token to prove independent random salt/nonce -> distinct ciphertext.
		w1 := f.expect(t, http.MethodPost, "/api/cloudflare/accounts", masterKey, jsonBody(object{"name": "A1", "token": token1}), http.StatusOK)
		w2 := f.expect(t, http.MethodPost, "/api/cloudflare/accounts", masterKey, jsonBody(object{"name": "A2", "token": token1}), http.StatusOK)
		id1 := required(t, asMap(decode(t, w1)["data"]), "id")

		rawDisk := read(t, f.path("cloudflare.json"))
		excludes(t, rawDisk, token1, envTok)
		mode(t, f.path("cloudflare.json"), 0o600)

		var disk struct {
			Accounts []map[string]any `json:"accounts"`
		}
		if err := json.Unmarshal([]byte(rawDisk), &disk); err != nil {
			t.Fatal(err)
		}
		if len(disk.Accounts) != 2 {
			t.Fatalf("expected 2 stored accounts (env must not be persisted), got %d", len(disk.Accounts))
		}
		for _, acc := range disk.Accounts {
			if acc["enc"] != "v1" || str(acc["token_enc"]) == "" || acc["token_hint"] != "****1111" {
				t.Fatalf("unexpected encrypted record: %#v", acc)
			}
			if _, hasPlain := acc["token"]; hasPlain {
				t.Fatalf("plaintext token field must not exist on disk: %#v", acc)
			}
		}
		if disk.Accounts[0]["token_enc"] == disk.Accounts[1]["token_enc"] {
			t.Fatal("two records with identical token must have distinct salt/nonce ciphertexts")
		}

		// Restart and verify encrypted token decrypts cleanly for live CF calls.
		f.restart(t)
		f.application.SetCloudflareForTest(srv.URL, srv.Client())
		wTest := f.expect(t, http.MethodPost, "/api/cloudflare/accounts/"+id1+"/test", masterKey, "", http.StatusOK)
		field(t, asMap(decode(t, wTest)["data"]), "zones_count", 1)
		excludes(t, w1.Body.String()+w2.Body.String()+wTest.Body.String()+logs.String()+read(t, f.path(auditFile)), token1, envTok)
	})

	t.Run("legacy-plaintext-auto-migration-and-fail-closed", func(t *testing.T) {
		f := newFixture(t)
		t.Cleanup(func() { _ = f.application.Close() })

		// Seed legacy plaintext cloudflare.json before startup.
		mustWriteJSON(t, f.path("cloudflare.json"), object{
			"accounts": []object{
				{"id": "cf_legacy1", "name": "Legacy", "token": token2, "enabled": true, "domains": []string{"legacy.org"}, "created_at": "2026-12-30 14:00"},
			},
		})
		// Restart triggers startup migration.
		f.restart(t)

		rawDisk := read(t, f.path("cloudflare.json"))
		excludes(t, rawDisk, token2)
		containsAll(t, rawDisk, `"enc": "v1"`, `"token_enc"`, `"token_hint": "****2222"`)

		cf, srv := newMockMultiCloudflare(t)
		cf.zones[token2] = []multiCFZone{{ID: "zl", Name: "legacy.org"}}
		f.application.SetCloudflareForTest(srv.URL, srv.Client())
		w := f.expect(t, http.MethodPost, "/api/cloudflare/accounts/cf_legacy1/test", masterKey, "", http.StatusOK)
		field(t, asMap(decode(t, w)["data"]), "zones_count", 1)

		// If migration write fails, it must return an error and NOT silently drop the token.
		mustWriteJSON(t, f.path("cloudflare.json"), object{
			"accounts": []object{
				{"id": "cf_legacy2", "name": "Legacy2", "token": token2, "enabled": true, "domains": []string{}, "created_at": "2026-12-30 14:00"},
			},
		})
		f.fault(t, "cloudflare.write")
		f.expect(t, http.MethodGet, "/api/cloudflare/accounts", masterKey, "", http.StatusServiceUnavailable)
		// Original legacy file must still be intact on disk!
		containsAll(t, read(t, f.path("cloudflare.json")), token2)
		f.fault(t, "")
	})

	t.Run("master-key-change-fails-cleanly-and-rekeys", func(t *testing.T) {
		t.Setenv("CLOUDFLARE_API_TOKEN", "")
		f := newFixture(t)
		f.cfg.MailHost = "mx.rekey.org"
		f.restart(t)
		t.Cleanup(func() { _ = f.application.Close() })

		cf, srv := newMockMultiCloudflare(t)
		cf.zones[token1] = []multiCFZone{{ID: "zr", Name: "rekey.org"}}
		f.application.SetCloudflareForTest(srv.URL, srv.Client())

		w := f.expect(t, http.MethodPost, "/api/cloudflare/accounts", masterKey, jsonBody(object{"name": "Main", "token": token1}), http.StatusOK)
		id := required(t, asMap(decode(t, w)["data"]), "id")

		// Rotate master key in env file and restart.
		mustWrite(t, f.env, "API_KEY="+newMaster+"\n", 0o600)
		f.restart(t)
		f.application.SetCloudflareForTest(srv.URL, srv.Client())

		// Listing surfaces decrypt_error & rekey_required instead of crashing or leaking garbage.
		wList := f.expect(t, http.MethodGet, "/api/cloudflare/accounts", newMaster, "", http.StatusOK)
		listData := asMap(decode(t, wList)["data"])
		if listData["rekey_required"] != true {
			t.Fatalf("expected rekey_required=true, got %#v", listData)
		}
		// Attempting to use undecryptable token fails cleanly with 409 (never sends garbage to CF).
		f.expect(t, http.MethodPost, "/api/cloudflare/accounts/"+id+"/test", newMaster, "", http.StatusConflict)
		f.expect(t, http.MethodGet, "/api/cloudflare/zones", newMaster, "", http.StatusConflict)
		f.expect(t, http.MethodPost, "/api/domains", newMaster, `{"domain":"rekey.org","check":false}`, http.StatusConflict)

		// Wrong old_master_key is rejected with 400.
		f.expect(t, http.MethodPost, "/api/cloudflare/rekey", newMaster, `{"old_master_key":"wrong-old-key"}`, http.StatusBadRequest)
		// Non-master cannot call rekey.
		f.expect(t, http.MethodPost, "/api/cloudflare/rekey", childKey, jsonBody(object{"old_master_key": masterKey}), http.StatusForbidden)

		// Correct old_master_key re-encrypts cleanly under newMaster!
		wRekey := f.expect(t, http.MethodPost, "/api/cloudflare/rekey", newMaster, jsonBody(object{"old_master_key": masterKey}), http.StatusOK)
		field(t, asMap(decode(t, wRekey)["data"]), "rekeyed", 1)
		excludes(t, read(t, f.path("cloudflare.json")), token1, masterKey, newMaster)

		// Now testing and syncing work again under newMaster!
		wTest := f.expect(t, http.MethodPost, "/api/cloudflare/accounts/"+id+"/test", newMaster, "", http.StatusOK)
		field(t, asMap(decode(t, wTest)["data"]), "zones_count", 1)
		ev := f.data(t, http.MethodGet, events+"?action=cloudflare.rekey&result=success", newMaster, "", http.StatusOK)
		if rows, _ := ev["items"].([]any); len(rows) == 0 {
			t.Fatal("missing cloudflare.rekey audit event")
		}
		excludes(t, read(t, f.path(auditFile)), token1, masterKey, newMaster)
	})
}
