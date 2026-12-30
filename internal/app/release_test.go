package app_test

import (
	"compress/gzip"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestE01(t *testing.T) {
	// Keep the numbered scenarios individually runnable with go test -run.
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	var tests strings.Builder
	for _, file := range files {
		tests.WriteString(read(t, file))
	}
	for group, n := range map[string]int{"M": 23, "T": 15, "K": 7, "C": 9, "R": 7, "D": 11, "J": 11, "W": 11, "N": 6, "Q": 7, "V": 8, "A": 5, "E": 5} {
		for i := 1; i <= n; i++ {
			name := fmt.Sprintf("func Test%s%02d(", group, i)
			if strings.Count(tests.String(), name) != 1 {
				t.Error("missing or duplicated", name)
			}
		}
	}
	f := isolated(t)
	old := f.token(t, boxA)
	next := f.data(t, "POST", refresh, old, "", 200)
	if next["token"] == old {
		t.Error("refresh reused old credential")
	}
	excludes(t, f.expect(t, "GET", keys, masterKey, "", 200).Body.String(), childKey)
	f.expect(t, "GET", me, old, "", 401)
}

func TestE02(t *testing.T) {
	// Full go test (including -race) and vet are run by the outer test runner.
	t.Run("build", func(t *testing.T) {
		if _, e := buildCLI(); e != nil {
			t.Fatal(e)
		}
	})
	t.Run("installer", func(t *testing.T) {
		if o, e := exec.Command("bash", "-n", "../../deploy/install.sh").CombinedOutput(); e != nil {
			t.Fatalf("%v %s", e, o)
		}
	})
	t.Run("ui", func(t *testing.T) {
		if _, err := exec.LookPath("node"); err != nil {
			t.Skip("Node unavailable")
		}
		js := regexp.MustCompile(`(?s)<script>(.*)</script>`).FindStringSubmatch(read(t, "../../prod/new_index.html"))
		if len(js) != 2 {
			t.Fatal("no console script")
		}
		cmd := exec.Command("node", "--check", "-")
		cmd.Stdin = strings.NewReader(js[1])
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	})
	for _, p := range []string{"compose.yaml", "compose.mailbucket.yaml"} {
		t.Run(p, func(t *testing.T) {
			services := render(t, p)
			if p == "compose.yaml" {
				field(t, asMap(asMap(services["inbucket"])["environment"]), "INBUCKET_MAILBOXNAMING", "full")
			}
		})
	}
}

func TestE03(t *testing.T) {
	for _, file := range []string{"README.md", "README.en.md", "baseline/openapi.yaml", "prod/new_index.html"} {
		t.Run(file, func(t *testing.T) {
			doc := read(t, "../../"+file)
			excludes(t, strings.ToLower(doc), "clawpai/mailbucket", "/api/proxy", "/api/v1/mailbox/", "inbucket/inbucket:latest")
			if strings.HasPrefix(file, "README") {
				containsAll(t, doc, fork, "INBUCKET_MAILBOXNAMING=full", "443", "25", "HttpOnly", "TXT", "MAILGO_SEND_ENABLED", "MAILGO_TRUSTED_PROXIES", "MAILGO_RATE_LOGIN", "MAILGO_RATE_CREATE", "MAILGO_RATE_READ", "MAILGO_RATE_SEND", "MAILGO_ADDRESS_QUOTA", "deliveryId")
			} else {
				containsAll(t, doc, "/token/revoke", "/challenge", "/verify", "/audit/events", "delete_account", "quota_exceeded", "429")
			}
		})
	}
}

func TestE04(t *testing.T) {
	t.Run("rehearsal", func(t *testing.T) {
		m := legacy(t)
		before := tree(t, m.data)
		m.run(t, "preflight")
		if jsonBody(before) != jsonBody(tree(t, m.data)) {
			t.Error("preflight mutated live data")
		}
		m.run(t, "migrate")
		m.checkKey(t)
		mustWrite(t, m.file("keys.json"), "{", 0600)
		m.run(t, "restore")
		m.checkKey(t)
	})
	t.Run("runbook", func(t *testing.T) {
		docs, _ := filepath.Glob("../../docs/*.md")
		text := read(t, "../../README.md")
		for _, p := range docs {
			text += "\n" + read(t, p)
		}
		containsAll(t, text, "停写", "备份", "预检", "迁移", "TXT", "Token", "重新登录", "监听", "双域", "回退", "旧版本", "轮换", "加密", "数据卷", "catch-all")
	})
}

func TestE05(t *testing.T) {
	for _, kind := range []string{"outside", "leaf", "directory"} {
		for _, endpoint := range []string{"raw", "detail", "history", "archive", "delete"} {
			t.Run(kind+"/"+endpoint, func(t *testing.T) {
				f := newFixture(t)
				outside := t.TempDir()
				path := filepath.Join(outside, "outside.raw")
				marker := "outside-private-marker"
				raw := "From: sender@example.com\r\nTo: sam@example.net\r\nSubject: " + marker + "\r\n\r\n" + marker
				base := f.mailData
				if endpoint == "archive" || endpoint == "delete" {
					base = f.cfg.HistoryArchiveDir
					if e := os.MkdirAll(base, 0700); e != nil {
						t.Fatal(e)
					}
					path = filepath.Join(outside, "mail.eml.gz")
					out, e := os.Create(path)
					if e != nil {
						t.Fatal(e)
					}
					z := gzip.NewWriter(out)
					if _, e = z.Write([]byte(raw)); e != nil {
						t.Fatal(e)
					}
					if e = z.Close(); e != nil {
						t.Fatal(e)
					}
					if e = out.Close(); e != nil {
						t.Fatal(e)
					}
				} else {
					mustWrite(t, path, raw, 0600)
				}
				before := read(t, path)
				ref := path
				switch kind {
				case "leaf":
					ref = filepath.Join(base, filepath.Base(path))
					if e := os.Symlink(path, ref); e != nil {
						t.Fatal(e)
					}
				case "directory":
					link := filepath.Join(base, "redirect")
					if e := os.Symlink(outside, link); e != nil {
						t.Fatal(e)
					}
					ref = filepath.Join(link, filepath.Base(path))
				}
				p := "/api/audit/recent/message"
				method := "GET"
				if endpoint == "detail" || endpoint == "raw" {
					if endpoint == "raw" {
						p += "/raw"
					}
					p += "?path=" + url.QueryEscape(ref)
				} else {
					event := object{"id": "sample", "direction": "in"}
					if endpoint == "history" {
						event["raw_ref"] = ref
					} else {
						event["archive_ref"] = ref
					}
					f.mustWriteHistoryEvents(t, []object{event})
					p = "/api/history/messages/sample"
					if endpoint == "delete" {
						method = "DELETE"
					}
				}
				w := f.call(method, p, masterKey, "")
				excludes(t, w.Body.String(), marker)
				if endpoint == "raw" || endpoint == "detail" {
					status(t, w, 400, 403, 404)
				}
				if read(t, path) != before {
					t.Error("outside file changed")
				}
			})
		}
	}
}
