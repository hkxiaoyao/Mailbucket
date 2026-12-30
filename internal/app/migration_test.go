package app_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hkxiaoyao/Mailbucket/internal/app"
)

// Build the actual CLI once. All invocations use temporary data, loopback
// listeners and an isolated environment. No production configuration is read.
var binaryDir string

func TestMain(m *testing.M) {
	result := m.Run()
	if binaryDir != "" {
		_ = os.RemoveAll(binaryDir)
	}
	os.Exit(result)
}

var buildCLI = sync.OnceValues(func() (string, error) {
	dir, err := os.MkdirTemp("", "mailbucket-cli-")
	if err != nil {
		return "", err
	}
	binaryDir = dir
	path := filepath.Join(dir, "mailbucket")
	out, err := exec.Command("go", "build", "-o", path, "../../cmd/mail-go").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("build: %w: %s", err, out)
	}
	return path, nil
})

func cli(t *testing.T, dir string, args ...string) *exec.Cmd {
	t.Helper()
	path, err := buildCLI()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "MAILGO_HTTP_ADDR=127.0.0.1:0", "MAILGO_SMTP_ADDR=127.0.0.1:0", "MAILGO_PROXY_GATEWAY_ADDR=127.0.0.1:0", "MAILGO_INBUCKET_URL=http://127.0.0.1:1"}
	return cmd
}

type migration struct{ dir, data, backup string }

func legacy(t *testing.T) migration {
	t.Helper()
	dir := t.TempDir()
	m := migration{dir, filepath.Join(dir, "data"), filepath.Join(dir, "backup")}
	if err := os.Mkdir(m.data, 0700); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, m.file("mailbucket.env"), "API_KEY="+masterKey+"\n", 0600)
	mustWriteJSON(t, m.file("domains.json"), object{"domains": []string{"example.net"}, "enabled": []string{"example.net"}})
	mustWriteJSON(t, m.file("keys.json"), object{"keys": []object{{"id": "child-id", "name": "child", "domains": []string{"example.net"}, "value": childKey, "extra": "keep", "expires_at": 2000000000}}})
	mustWriteJSON(t, m.file("key_usage.json"), object{hash12(childKey): object{"count": 42}})
	mustWriteJSON(t, m.file("send_log.json"), object{"log": []object{{"from": "sam@example.net", "to": "test@example.com", "subject": "unique-send-event", "status": "ok", "time": "01-02 15:04:05"}}})
	return m
}

func (m migration) file(name string) string { return filepath.Join(m.data, name) }
func (m migration) command(t *testing.T, op string) *exec.Cmd {
	cmd := cli(t, m.dir, "-mode", op)
	cmd.Env = append(cmd.Env, "MAILGO_DATA_DIR="+m.data, "MAILGO_BACKUP_DIR="+m.backup)
	return cmd
}

func (m migration) run(t *testing.T, op string) string {
	t.Helper()
	out, err := m.command(t, op).CombinedOutput()
	if err != nil {
		t.Fatalf("offline %s: %v, %.200s", op, err, out)
	}
	excludes(t, string(out), masterKey, childKey)
	return string(out)
}

func (m migration) checkKey(t *testing.T) {
	t.Helper()
	k := read(t, m.file("keys.json"))
	excludes(t, k, childKey, `"value"`)
	containsAll(t, k, digest(childKey), "child-id", "child", "example.net", "keep", "2000000000")
	containsAll(t, read(t, m.file("key_usage.json")), "42")
	a, e := app.New(app.Config{
		HealthFile: m.file("domain_health.json"), WebhooksFile: m.file("webhooks.json"), WebhookDeliveriesFile: m.file("webhook_deliveries.json"),
		MailDataBase: m.file("mail"), InbucketURL: "http://127.0.0.1:1",
		EnvFile: m.file("mailbucket.env"), KeysFile: m.file("keys.json"), DomainsFile: m.file("domains.json"), UsageFile: m.file("key_usage.json"), StatsFile: m.file("stats.json"),
		SendLogFile: m.file("send_log.json"), MailboxHistoryFile: m.file("mailbox_history.json"), HistoryEventsFile: m.file("history_events.json"),
		HistoryStateFile: m.file("history_state.json"), HistorySettingsFile: m.file("history_settings.json"), HistoryArchiveDir: m.file("archive"), DisableJobs: true,
	})
	if e != nil {
		t.Fatal(e)
	}
	status(t, request(t, a.Handler(), "GET", "/auth", childKey, "", ""), 200)
	rows := decode(t, request(t, a.Handler(), "GET", keys, masterKey, "", ""))["keys"].([]any)
	field(t, asMap(rows[0]), "calls", 43)
}

func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.Type().IsRegular() {
			out[strings.TrimPrefix(path, dir+"/")] = digest(read(t, path))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestJ01(t *testing.T) {
	for _, name := range []string{"optional", "env", "domains.json"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			if name != "optional" {
				if err := os.Remove(f.path(name)); err != nil {
					t.Fatal(err)
				}
				rejectStartup(t, f, "")
				return
			}
			for _, p := range []string{f.keys, f.webhooks, f.deliveries, f.sendLog, f.usage, f.stats, f.health, f.historySettings, f.cfg.HistoryStateFile} {
				if e := os.Remove(p); e != nil && !os.IsNotExist(e) {
					t.Fatal(e)
				}
			}
			if _, e := app.New(f.cfg); e != nil {
				t.Fatal(e)
			}
			for _, p := range []string{f.keys, f.webhooks, f.deliveries, f.sendLog, f.usage, f.stats} {
				mode(t, p, 0600)
				if !json.Valid([]byte(read(t, p))) {
					t.Error(p)
				}
			}
		})
	}
}

func TestJ02(t *testing.T) {
	m := legacy(t)
	m.run(t, "migrate")
	m.checkKey(t)
	mode(t, m.backup, 0700)
}

func TestJ03(t *testing.T) {
	m := legacy(t)
	m.run(t, "migrate")
	for p := range tree(t, m.dir) {
		if p != "data/mailbucket.env" {
			excludes(t, read(t, filepath.Join(m.dir, p)), masterKey, childKey)
		}
	}
	containsAll(t, read(t, filepath.Join(m.backup, "keys.json")), digest(childKey))
}

func TestJ04(t *testing.T) {
	t.Run("live-state", func(t *testing.T) {
		f := compatibleMailbox(t)
		s := subscribe(t, f, 204)
		tok := f.token(t, boxA)
		cycle(t, f)
		s.check(t, boxA+"/7")
		f.expect(t, "POST", revoke, tok, "", 204)
		if err := f.application.Close(); err != nil {
			t.Fatal(err)
		}
		m := migration{dir: t.TempDir(), data: f.root, backup: filepath.Join(t.TempDir(), "backup")}
		mustWrite(t, m.file("mailbucket.env"), read(t, f.env), 0600)
		m.run(t, "backup")
		for _, p := range []string{"revocations.json", "webhook_state.json", "addresses.json", "mailbox_history.json", "key_usage.json"} {
			if _, err := os.Stat(filepath.Join(m.backup, p)); err != nil {
				t.Errorf("snapshot missing %s", p)
			}
			if err := os.Remove(m.file(p)); err != nil {
				t.Fatal(err)
			}
		}
		m.run(t, "restore")
		a, err := app.New(f.cfg)
		if err != nil {
			t.Fatal(err)
		}
		f.application = a
		f.handler = a.Handler()
		f.denyExternalMail()
		f.expect(t, "GET", me, tok, "", 401)
		f.watched(t, 1)
		historyID(t, f, boxA)
		cycle(t, f)
		s.check(t, boxA+"/7")
	})

	m := legacy(t)
	m.run(t, "migrate")
	mode(t, m.backup, 0700)
	var manifest struct {
		Version int               `json:"version"`
		Files   map[string]string `json:"files"`
	}
	if err := readJSONFile(filepath.Join(m.backup, "manifest.json"), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Version < 1 || len(manifest.Files) < 3 {
		t.Fatal("incomplete snapshot manifest")
	}
	for p, hash := range tree(t, m.backup) {
		mode(t, filepath.Join(m.backup, p), 0600)
		if p != "manifest.json" && manifest.Files[p] != hash {
			t.Errorf("digest mismatch: %s", p)
		}
	}
	m.data = filepath.Join(m.dir, "restored")
	if err := os.Mkdir(m.data, 0700); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, m.file("mailbucket.env"), "API_KEY="+masterKey+"\n", 0600)
	m.run(t, "restore")
	m.checkKey(t)
	f := newFixture(t)
	f.expect(t, "GET", "/backup/keys.json", masterKey, "", 404)
}

func TestJ05(t *testing.T) {
	for name, bad := range map[string]string{
		"truncated": `{"keys":[`, "empty": "", "trailing": `{"keys":[]}x`, "second": `{"keys":[]}{}`, "duplicate": `{"keys":[],"keys":[]}`,
		"type": `{"keys":42}`, "version": `{"schema_version":999,"keys":[]}`, "id": `{"keys":[{"id":"a","value":"one"},{"id":"a","value":"two"}]}`,
		"hash": `{"keys":[{"id":"a","hash":"short","algorithm":"sha256"}]}`, "conflict": `{"keys":[{"id":"a","hash":"` + digest("other") + `","value":"` + childKey + `"}]}`,
		"foreign-key": `{"addresses":[{"address":"sam@example.net","keyId":"missing"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			path := f.keys
			if name == "foreign-key" {
				path = f.path("addresses.json")
			}
			mustWrite(t, path, bad, 0600)
			defer func() {
				if read(t, path) != bad {
					t.Error("invalid input overwritten")
				}
			}()
			rejectStartup(t, f, filepath.Base(path))
		})
	}
	for _, name := range []string{"domains.json", proofs, "domain_health.json", "key_usage.json", "stats.json", "webhooks.json", "webhook_deliveries.json", "send_log.json", "mailbox_history.json", "history_events.json", "history_state.json", "history_settings.json", "addresses.json", "revocations.json", "webhook_state.json"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			p := f.path(name)
			mustWrite(t, p, "{", 0600)
			rejectStartup(t, f, name)
			if read(t, p) != "{" {
				t.Error("invalid input overwritten")
			}
		})
	}
}

func TestJ06(t *testing.T) {
	t.Run("oversize", func(t *testing.T) {
		f := newFixture(t)
		mustWrite(t, f.keys, `{"keys":[]}`+strings.Repeat(" ", 16<<20), 0600)
		rejectStartup(t, f, "keys.json")
	})
	for _, kind := range []string{"missing", "digest", "escape", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			m := legacy(t)
			m.run(t, "migrate")
			p := filepath.Join(m.backup, "keys.json")
			outside := filepath.Join(m.dir, "sentinel")
			mustWrite(t, outside, "protected", 0600)
			switch kind {
			case "missing", "symlink":
				if e := os.Remove(p); e != nil {
					t.Fatal(e)
				}
				if kind == "symlink" {
					if e := os.Symlink(outside, p); e != nil {
						t.Fatal(e)
					}
				}
			case "digest":
				mustWrite(t, p, `{"keys":[]}`, 0600)
			case "escape":
				path := filepath.Join(m.backup, "manifest.json")
				var doc object
				if err := readJSONFile(path, &doc); err != nil {
					t.Fatal(err)
				}
				asMap(doc["files"])["../sentinel"] = digest("protected")
				mustWriteJSON(t, path, doc)
			}
			before := tree(t, m.data)
			if out, err := m.command(t, "restore").CombinedOutput(); err == nil {
				t.Errorf("unsafe restore: %.100s", out)
			}
			if jsonBody(before) != jsonBody(tree(t, m.data)) || read(t, outside) != "protected" {
				t.Error("failed restore changed data")
			}
		})
	}
}

func TestJ07(t *testing.T) {
	for _, point := range []string{"backup", "validate", "write", "sync", "rename", "commit"} {
		t.Run(point, func(t *testing.T) {
			m := legacy(t)
			before := tree(t, m.data)
			// Use the offline migration API's I/O boundary, never a production fault flag.
			f := newFixture(t)
			runner, ok := any(f.application).(interface {
				MigrateForTest(string, string, func(string) error) error
			})
			if !ok {
				m.run(t, "preflight")
				t.Fatal("no fault injection at migration boundary")
			}
			hit := false
			err := runner.MigrateForTest(m.data, m.backup, func(stage string) error {
				if stage == point {
					hit = true
					return fmt.Errorf("failed %s", point)
				}
				return nil
			})
			if !hit || err == nil {
				t.Fatalf("did not stop on %s failure", point)
			}
			if jsonBody(before) != jsonBody(tree(t, m.data)) && point != "commit" {
				t.Error("mixed snapshot")
			}
			m.run(t, "migrate")
			m.checkKey(t)
		})
	}
}

func TestJ08(t *testing.T) {
	for _, kind := range []string{"twice", "concurrent"} {
		t.Run(kind, func(t *testing.T) {
			m := legacy(t)
			if kind == "twice" {
				m.run(t, "migrate")
				before := read(t, m.file("keys.json"))
				m.run(t, "migrate")
				if read(t, m.file("keys.json")) != before {
					t.Error("second migration changed key")
				}
			} else {
				a, b := m.command(t, "migrate"), m.command(t, "migrate")
				if err := a.Start(); err != nil {
					t.Fatal(err)
				}
				err := b.Run()
				if a.Wait() != nil && err != nil {
					t.Fatal("neither concurrent migration committed")
				}
			}
			m.checkKey(t)
			if strings.Count(read(t, m.file("history_events.json")), "unique-send-event") != 1 {
				t.Error("legacy history event missing or duplicated")
			}
		})
	}
}

func TestJ09(t *testing.T) {
	for _, name := range []string{"keys.json", "domains.json", "webhooks.json", "webhook_state.json"} {
		t.Run(name, func(t *testing.T) {
			f := compatibleMailbox(t)
			s := subscribe(t, f, 202)
			f.token(t, boxA)
			p := f.path(name)
			mustWrite(t, p, "{", 0600)
			defer func() {
				if read(t, p) != "{" {
					t.Error("overwrote damaged state")
				}
			}()
			switch name {
			case "keys.json":
				f.expect(t, "POST", keys, masterKey, `{"name":"new"}`, 503)
			case "domains.json":
				f.expect(t, "PUT", domainAPI, masterKey, `{"enabled":true}`, 503)
			case "webhooks.json":
				f.expect(t, "POST", hooks, masterKey, jsonBody(object{"url": s.url}), 503)
			default:
				if f.application.RunWebhookCycleForTest() == nil {
					t.Error("corrupt cursor not reported")
				}
				s.check(t)
			}
		})
	}
}

func TestJ10(t *testing.T) {
	for name, body := range map[string]string{"invalid": "{", "trailing": "{}x", "second": "{}{}", "duplicate": `{"address":"sam@example.com","address":"sam@example.net"}`, "oversize": "{}" + strings.Repeat(" ", 2<<20)} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			want := 400
			if name == "oversize" {
				want = 413
			}
			w := f.call("POST", accounts, masterKey, body)
			f.watched(t, 0)
			status(t, w, want)
		})
	}
}

func TestJ11(t *testing.T) {
	f := isolated(t)
	f.seedMailbox("sam", []object{{"id": 7, "to": []string{boxA}}, {"id": 8, "to": []string{boxB}}})
	f.seedMailbox(boxB, nil)
	f.mustWriteHistoryEvents(t, []object{{"id": "ambiguous", "to": boxB, "address": "sam", "direction": "in"}})
	s := subscribe(t, f, 200)
	f.expect(t, "POST", watch, childKey, addrBody(boxB), 200)
	d := f.data(t, "GET", msgPath("", boxB), childKey, "", 200)
	field(t, d, "total", 0)
	cycle(t, f)
	s.check(t)
	f.expect(t, "GET", "/api/history/messages/ambiguous", childKey, "", 403)
	if len(f.mailboxes["sam"]) != 2 {
		t.Error("old volume changed")
	}
}
