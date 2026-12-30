package app_test

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

var pathParamRE = regexp.MustCompile(`\{[^/}]+\}`)

func normalizeRouteKey(method, path string) string {
	return strings.ToUpper(strings.TrimSpace(method)) + " " + pathParamRE.ReplaceAllString(strings.TrimSpace(path), "{}")
}

// parseOpenAPIRoutes extracts all (METHOD, path) routes declared in baseline/openapi.yaml,
// honoring top-level /v1 server base URL vs per-path root servers overrides.
func parseOpenAPIRoutes(t *testing.T, yamlText string) map[string]bool {
	t.Helper()
	routes := map[string]bool{}
	lines := strings.Split(yamlText, "\n")
	inPaths := false
	curPath := ""
	curRoot := false
	methods := map[string]bool{
		"get": true, "post": true, "put": true, "patch": true, "delete": true, "options": true, "head": true,
	}
	for _, raw := range lines {
		if strings.TrimSpace(raw) == "" || strings.HasPrefix(strings.TrimSpace(raw), "#") {
			continue
		}
		if raw == "paths:" {
			inPaths = true
			continue
		}
		if inPaths && !strings.HasPrefix(raw, " ") {
			break // Reached next top-level section (e.g. components:)
		}
		if !inPaths {
			continue
		}
		if strings.HasPrefix(raw, "  /") && strings.HasSuffix(strings.TrimSpace(raw), ":") {
			curPath = strings.TrimSuffix(strings.TrimSpace(raw), ":")
			curRoot = false
			continue
		}
		if curPath == "" {
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(raw, "    servers:") && !strings.Contains(trimmed, "/v1") {
			curRoot = true
			continue
		}
		if strings.HasPrefix(raw, "    ") && !strings.HasPrefix(raw, "      ") && strings.HasSuffix(trimmed, ":") {
			key := strings.TrimSuffix(trimmed, ":")
			if methods[key] {
				fullPath := curPath
				if !curRoot && !strings.HasPrefix(curPath, "/v1/") {
					fullPath = "/v1" + curPath
				}
				routes[normalizeRouteKey(key, fullPath)] = true
			}
		}
	}
	return routes
}

func TestOpenAPIRouteConsistency(t *testing.T) {
	f := newFixture(t)
	t.Cleanup(func() { _ = f.application.Close() })

	yamlText := read(t, "../../baseline/openapi.yaml")
	declared := parseOpenAPIRoutes(t, yamlText)
	if len(declared) == 0 {
		t.Fatal("parsed 0 routes from baseline/openapi.yaml")
	}

	registered := map[string]bool{}
	for _, pattern := range f.application.RegisteredRoutesForTest() {
		method, path, ok := strings.Cut(pattern, " ")
		if !ok {
			t.Fatalf("malformed registered route %q", pattern)
		}
		registered[normalizeRouteKey(method, path)] = true
	}

	var missingInOpenAPI []string
	for route := range registered {
		if !declared[route] {
			missingInOpenAPI = append(missingInOpenAPI, route)
		}
	}
	var missingInCode []string
	for route := range declared {
		if !registered[route] {
			missingInCode = append(missingInCode, route)
		}
	}
	sort.Strings(missingInOpenAPI)
	sort.Strings(missingInCode)
	if len(missingInOpenAPI) > 0 || len(missingInCode) > 0 {
		t.Fatalf("OpenAPI route drift detected:\n  registered but missing in baseline/openapi.yaml: %v\n  declared in baseline/openapi.yaml but not registered: %v",
			missingInOpenAPI, missingInCode)
	}
}

func TestMetricsEndpoint(t *testing.T) {
	f := newFixture(t)
	t.Cleanup(func() { _ = f.application.Close() })

	// Auth boundaries: anonymous 401, child key 403, temp token 403.
	tmp := f.token(t, boxA)
	f.expect(t, http.MethodGet, "/metrics", "", "", http.StatusUnauthorized)
	f.expect(t, http.MethodGet, "/metrics", childKey, "", http.StatusForbidden)
	f.expect(t, http.MethodGet, "/metrics", tmp, "", http.StatusForbidden)

	// Seed a never-expire address and a today inbound history event.
	f.data(t, http.MethodPost, accounts, masterKey, `{"localPart":"pinm","domain":"example.com","expires_in":0}`, http.StatusCreated)
	f.mustWriteHistoryEvents(t, []map[string]any{
		{"id": "ev1", "direction": "in", "source": "scan", "observed_at": time.Now().UTC().Format(time.RFC3339), "address": boxA, "subject": "today"},
		{"id": "ev2", "direction": "out", "source": "send", "observed_at": time.Now().UTC().Format(time.RFC3339), "address": boxA, "subject": "outbound"},
	})

	w := f.expect(t, http.MethodGet, "/metrics", masterKey, "", http.StatusOK)
	data := asMap(decode(t, w)["data"])
	field(t, data, "domains_total", 3)
	field(t, data, "domains_active", 2)
	field(t, data, "addresses_total", 2)
	field(t, data, "addresses_never_expire", 1)
	field(t, data, "messages_today", 1)
	field(t, data, "webhook_queue_pending", 0)
	health := asMap(data["health"])
	field(t, health, "healthy_domains", 3)
	field(t, health, "unhealthy_domains", 0)
}

func TestScheduledBackupSettingsRunPruneAndNoPlaintextToken(t *testing.T) {
	const cfSecret = "cf-backup-never-plaintext-secret-7777"
	t.Setenv("CLOUDFLARE_API_TOKEN", "")
	f := newFixture(t)
	t.Cleanup(func() { _ = f.application.Close() })

	// Auth checks.
	tmp := f.token(t, boxA)
	f.expect(t, http.MethodGet, "/api/backup/settings", "", "", http.StatusUnauthorized)
	f.expect(t, http.MethodGet, "/api/backup/settings", childKey, "", http.StatusForbidden)
	f.expect(t, http.MethodPut, "/api/backup/settings", tmp, `{"enabled":true}`, http.StatusForbidden)
	f.expect(t, http.MethodPost, "/api/backup/run", childKey, "", http.StatusForbidden)

	// Add a Cloudflare account (encrypted at rest via Item 1).
	f.expect(t, http.MethodPost, "/api/cloudflare/accounts", masterKey, jsonBody(object{"name": "ProdCF", "token": cfSecret}), http.StatusOK)

	// Configure scheduled backup target directory & retain_count = 2.
	targetDir := filepath.Join(t.TempDir(), "mb-backups")
	wPut := f.expect(t, http.MethodPut, "/api/backup/settings", masterKey, jsonBody(object{
		"enabled": true, "interval_hours": 12, "retain_count": 2, "target_dir": targetDir,
	}), http.StatusOK)
	settings := asMap(asMap(decode(t, wPut)["data"])["settings"])
	if settings["enabled"] != true || settings["interval_hours"] != float64(12) || settings["retain_count"] != float64(2) {
		t.Fatalf("unexpected backup settings: %#v", settings)
	}

	// Reject unsafe target_dir / out-of-range values.
	f.expect(t, http.MethodPut, "/api/backup/settings", masterKey, `{"target_dir":"/"}`, http.StatusBadRequest)
	f.expect(t, http.MethodPut, "/api/backup/settings", masterKey, `{"interval_hours":0}`, http.StatusBadRequest)

	// Run 3 backups -> retain_count=2 must prune oldest and keep 2 snapshots!
	var lastPath string
	for range 3 {
		wRun := f.expect(t, http.MethodPost, "/api/backup/run", masterKey, "", http.StatusOK)
		runData := asMap(decode(t, wRun)["data"])
		lastPath = required(t, runData, "path")
		time.Sleep(15 * time.Millisecond)
	}
	wGet := f.expect(t, http.MethodGet, "/api/backup/settings", masterKey, "", http.StatusOK)
	snaps := toStrings(t, asMap(decode(t, wGet)["data"])["snapshots"])
	if len(snaps) != 2 {
		t.Fatalf("expected retain_count=2 snapshots, got %d: %#v", len(snaps), snaps)
	}

	// Verify manifest.json exists AND backup files contain ZERO plaintext Cloudflare tokens!
	if _, err := os.Stat(filepath.Join(lastPath, "manifest.json")); err != nil {
		t.Fatalf("missing manifest.json in backup: %v", err)
	}
	cfBackupPath := filepath.Join(lastPath, "extra", "cloudflare.json")
	cfBackupRaw := read(t, cfBackupPath)
	excludes(t, cfBackupRaw, cfSecret)
	containsAll(t, cfBackupRaw, `"enc": "v1"`, `"token_enc"`, `"token_hint": "****7777"`)

	// Walk every file in the entire snapshot to prove no plaintext token exists anywhere!
	err := filepath.WalkDir(lastPath, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, readErr := os.ReadFile(p)
		if readErr != nil {
			return readErr
		}
		if strings.Contains(string(b), cfSecret) {
			t.Errorf("backup file %s leaked plaintext Cloudflare token", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	audit(t, f, "backup.settings", "success")
	audit(t, f, "backup.run", "success")
}
