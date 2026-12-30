package app_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/smtp"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const fork = "hkxiaoyao/Mailbucket"

func TestD01(t *testing.T) {
	for _, path := range []string{"cmd/mail-go/main.go", "prod/new_index.html", "baseline/openapi.yaml", "deploy/mailbucket.service", "Dockerfile", "compose.yaml", "compose.mailbucket.yaml"} {
		t.Run(path, func(t *testing.T) {
			excludes(t, strings.ToLower(read(t, "../../"+path)), "proxy_pool", "proxy-file", "/api/proxy", "gatewayconn", "proxy-gateway", "代理池", "8081")
		})
	}
	t.Run("legacy", func(t *testing.T) {
		m := legacy(t)
		mustWrite(t, m.file("proxy_pool.json"), "do not touch", 0600)
		out, err := cli(t, m.dir, "-help").CombinedOutput()
		if err != nil {
			t.Fatal(err)
		}
		excludes(t, string(out), "proxy-file", "proxy-gateway", "8081")
		f := newFixture(t)
		mustWrite(t, f.path("proxy_pool.json"), "invalid", 0600)
		f.restart(t)
		if read(t, f.path("proxy_pool.json")) != "invalid" {
			t.Error("changed legacy pool")
		}
	})
}

func TestD02(t *testing.T) {
	for _, p := range []string{"/api/proxy/random", "/api/proxy-pool", "/api/proxy-pool/import", "/api/proxy-pool/id"} {
		for _, m := range []string{"GET", "POST", "PUT", "DELETE"} {
			t.Run(m+p, func(t *testing.T) {
				f := newFixture(t)
				path := f.path("proxy_pool.json")
				mustWrite(t, path, `{"proxies":[]}`, 0600)
				w := f.call(m, p, masterKey, "{}")
				if read(t, path) != `{"proxies":[]}` {
					t.Error("proxy file changed")
				}
				status(t, w, 404)
			})
		}
	}
}

func render(t *testing.T, file string) object {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("Docker Compose unavailable")
	}
	cmd := exec.Command("docker", "compose", "--env-file", "/dev/null", "-f", "../../"+file, "config", "--format", "json")
	cmd.Env = append(os.Environ(), "INBUCKET_URL=http://inbucket:9000")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("compose config: %v", err)
	}
	var d object
	if err = json.Unmarshal(out, &d); err != nil {
		t.Fatal(err)
	}
	services := asMap(d["services"])
	if services["mailbucket"] == nil {
		t.Fatal("missing mailbucket service")
	}
	return services
}

var pin = regexp.MustCompile(`^inbucket/inbucket(:v?[0-9]+\.[0-9]+\.[0-9]+|(:[^@]+)?@sha256:[a-f0-9]{64})$`)

func inbucketImage(t *testing.T) string {
	t.Helper()
	ib := asMap(render(t, "compose.yaml")["inbucket"])
	image := str(ib["image"])
	if !pin.MatchString(image) {
		t.Errorf("unversioned Inbucket image %q", image)
	}
	field(t, asMap(ib["environment"]), "INBUCKET_MAILBOXNAMING", "full")
	containsAll(t, jsonBody(ib["volumes"]), "/storage")
	ports, _ := ib["ports"].([]any)
	for _, p := range ports {
		row := asMap(p)
		if row["published"] == "25" && row["target"] == float64(2500) && row["protocol"] == "tcp" {
			return image
		}
	}
	t.Error("missing SMTP port 25 -> 2500")
	return image
}

func TestD03(t *testing.T) {
	image := inbucketImage(t)
	for _, name := range []string{"README.md", "README.en.md"} {
		t.Run(name, func(t *testing.T) {
			doc := read(t, "../../"+name)
			containsAll(t, doc, image, "INBUCKET_MAILBOXNAMING=full", "25:2500", "/storage")
			excludes(t, doc, "inbucket/inbucket:latest")
		})
	}
}

func TestD04(t *testing.T) {
	for _, file := range []string{"compose.yaml", "compose.mailbucket.yaml"} {
		t.Run(file, func(t *testing.T) {
			for name, v := range render(t, file) {
				service := asMap(v)
				if service["network_mode"] == "host" {
					t.Error("host networking")
				}
				ports, _ := service["ports"].([]any)
				for _, raw := range ports {
					p := asMap(raw)
					host := net.ParseIP(str(p["host_ip"]))
					port := str(p["published"])
					if port == "8081" || !host.IsLoopback() && !(name == "inbucket" && port == "25" && p["target"] == float64(2500) || name != "inbucket" && port == "443" && p["target"] == float64(443)) {
						t.Errorf("unexpected %s binding %v", name, p)
					}
				}
			}
		})
	}
	for _, path := range []string{"deploy/mailbucket.service", "cmd/mail-go/main.go", "README.md", "README.en.md"} {
		t.Run(path, func(t *testing.T) {
			s := read(t, "../../"+path)
			excludes(t, s, "0.0.0.0:465", ":8081", "[::]:465", "0.0.0.0:8090", "[::]:8090", "proxy_pass http://127.0.0.1:9000")
			if strings.HasPrefix(path, "README") {
				containsAll(t, s, "443", "127.0.0.1:8090")
			}
		})
	}
	for _, p := range []string{"/api/v1/mailbox/" + boxA, "/api/v1/mailbox/" + boxA + "/7/source", "/ws"} {
		t.Run(p, func(t *testing.T) { f := isolated(t); defer f.checkCalls(t); f.expect(t, "GET", p, masterKey, "", 404) })
	}
}

type sandboxInstall struct{ dir, bin, trace string }

func installer(t *testing.T) sandboxInstall {
	t.Helper()
	tmp := t.TempDir()
	s := sandboxInstall{tmp + "/install", tmp + "/bin", tmp + "/trace"}
	if err := os.Mkdir(s.bin, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"id", "docker", "chown", "git"} {
		mustWrite(t, s.bin+"/"+name, `#!/bin/bash
echo "$(basename "$0") $*" >> "$TRACE"
case "$(basename "$0")" in
 id) echo 0 ;;
 git)
   case "$*" in
     clone*) mkdir -p "$MAILBUCKET_DIR/.git" "$MAILBUCKET_DIR/data"
       cp "$EXAMPLE" "$MAILBUCKET_DIR/data/domains.example.json" ;;
     *get-url*|*remote.origin.url*) echo "$ORIGIN" ;;
     *status*) echo "$DIRTY" ;;
     *diff*) test -z "$DIRTY" ;;
   esac ;;
esac
`, 0700)
	}
	return s
}

func (s sandboxInstall) run(t *testing.T, mode, repo, dirty string) (string, error) {
	t.Helper()
	example, err := filepath.Abs("../../data/domains.example.json")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "../../deploy/install.sh", mode, "--dir", s.dir)
	cmd.Env = []string{"PATH=" + s.bin + ":/usr/bin:/bin", "TRACE=" + s.trace, "EXAMPLE=" + example, "MAILBUCKET_DIR=" + s.dir, "ORIGIN=" + repo, "DIRTY=" + dirty, "HOME=" + s.bin, "DOCKER_HOST=unix://" + s.bin + "/disabled.sock"}
	out, e := cmd.CombinedOutput()
	return string(out), e
}

func TestD05(t *testing.T) {
	s := installer(t)
	out, err := s.run(t, "mailbucket", "", "")
	if err == nil {
		t.Error("accepted missing upstream")
	}
	containsAll(t, out, "--inbucket-url")
	excludes(t, read(t, s.trace), " up ", "clone")
	for _, doc := range []string{"README.md", "README.en.md"} {
		t.Run(doc, func(t *testing.T) {
			d := read(t, "../../"+doc)
			containsAll(t, d, "INBUCKET_MAILBOXNAMING=full", "sam@example.com", "sam@example.net")
			excludes(t, d, "--inbucket-url 'http://127.0.0.1:9000'")
		})
	}
}

func TestD06(t *testing.T) {
	s := installer(t)
	out, err := s.run(t, "all", "", "")
	if err != nil {
		t.Fatal(out)
	}
	containsAll(t, read(t, s.trace), "https://github.com/"+fork+".git")
	containsAll(t, read(t, "../../deploy/install.sh"), "raw.githubusercontent.com/"+fork)
	yaml := strings.ToLower(strings.ReplaceAll(read(t, "../../.github/workflows/build.yml"), "$"+"{{ github.repository }}", fork))
	containsAll(t, yaml, "ghcr.io/hkxiaoyao/mailbucket")
	containsAll(t, read(t, "../../go.mod"), "module github.com/"+fork+"\n")
	containsAll(t, read(t, "../../cmd/mail-go/main.go"), "github.com/"+fork+"/internal/app")
	if _, err = buildCLI(); err != nil {
		t.Fatal(err)
	}
}

func TestD07(t *testing.T) {
	for _, why := range []string{"upstream", "dirty", "clean"} {
		t.Run(why, func(t *testing.T) {
			s := installer(t)
			repo := "https://github.com/" + fork + ".git"
			if out, err := s.run(t, "all", repo, ""); err != nil {
				t.Fatal(out)
			}
			key := s.dir + "/data/mailbucket.env"
			mode(t, key, 0600)
			first := read(t, key)
			if len(first) < 40 || !strings.HasPrefix(first, "API_KEY=") {
				t.Error("missing random key")
			}
			sentinel := s.dir + "/data/keep"
			mustWrite(t, sentinel, "preserve", 0600)
			mustWrite(t, s.trace, "", 0600)
			dirty := ""
			switch why {
			case "upstream":
				repo = "https://github.com/clawpai/Mailbucket.git"
			case "dirty":
				dirty = " M compose.yaml"
			}
			out, e := s.run(t, "all", repo, dirty)
			trace := read(t, s.trace)
			if why == "clean" {
				if e != nil {
					t.Fatal(out)
				}
			} else {
				if e == nil || strings.TrimSpace(out) == "" {
					t.Error("unsafe update did not stop with guidance")
				}
				excludes(t, trace, "fetch", "pull", "checkout", "reset --hard", " up ")
			}
			if first != read(t, key) || read(t, sentinel) != "preserve" {
				t.Error("data lost on reinstall")
			}
		})
	}
}

func TestD09(t *testing.T) {
	for _, mode := range []string{"smtp", "all", "domain"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "domain" {
				f := newFixture(t)
				calls := f.mockSend(nil)
				f.expect(t, "PUT", domainAPI, masterKey, `{"sending":true}`, 200)
				f.expect(t, "POST", "/send", masterKey, sendBody, 403)
				if calls[2] != 0 {
					t.Error("sent")
				}
				return
			}
			m := legacy(t)
			cert, priv := makeTestCertificate(t, m.dir)
			command := cli(t, m.dir, "-mode", mode, "-cert-file", cert, "-cert-key-file", priv)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, command.Path, command.Args[1:]...)
			cmd.Env = command.Env
			cmd.Dir = m.dir
			out, err := cmd.CombinedOutput()
			if err == nil || ctx.Err() != nil || !strings.Contains(string(out), "MAILGO_SEND_ENABLED") {
				t.Errorf("expected send gate at startup, got %.240s", out)
			}
		})
	}
}

// This smoke test never accepts a user-supplied upstream or reuses a volume.
// Opt in on an isolated Docker runner with the pinned image preloaded.
func TestM22(t *testing.T) {
	image := inbucketImage(t)
	if t.Failed() {
		t.Fatal("SMTP isolation requires a pinned full-address deployment")
	}
	if os.Getenv("MAILBUCKET_TEST_INBUCKET") != "1" {
		t.Skip("isolated Inbucket not enabled")
	}
	docker := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("docker", args...).Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	id := docker("run", "-d", "--rm", "--pull=never", "-e", "INBUCKET_MAILBOXNAMING=full", "-p", "127.0.0.1::2500", "-p", "127.0.0.1::9000", image)
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(id) {
		t.Fatal("invalid test container ID")
	}
	defer docker("rm", "-f", id)
	addr := docker("port", id, "2500/tcp")
	f := newFixture(t)
	f.cfg.InbucketURL = "http://" + docker("port", id, "9000/tcp")
	f.restart(t)
	for i := range 100 {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = c.Close()
			break
		}
		if i == 99 {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, a := range []string{boxA, boxB} {
		raw := fmt.Sprintf("From: test@example.org\r\nTo: %s\r\nSubject: marker-%s\r\n\r\nmarker-%s\r\n", a, a, a)
		if err := smtp.SendMail(addr, nil, "test@example.org", []string{a}, []byte(raw)); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range []string{boxA, boxB} {
		d := f.data(t, "GET", msgPath("", a), masterKey, "", 200)
		field(t, d, "total", 1)
		rows, _ := d["messages"].([]any)
		if len(rows) != 1 {
			t.Fatal("mixed SMTP mailbox")
		}
		mid := required(t, asMap(rows[0]), "id")
		field(t, asMap(rows[0]), "subject", "marker-"+a)
		containsAll(t, str(f.data(t, "GET", source(a, mid), masterKey, "", 200)["data"]), "marker-"+a)
		if a == boxA {
			f.expect(t, "DELETE", msgPath("/"+mid, a), masterKey, "", 204)
		}
	}
}
