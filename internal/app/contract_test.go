package app_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hkxiaoyao/Mailbucket/internal/app"
)

type object = map[string]any

const (
	accounts = "/v1/accounts"
	me       = accounts + "/me"
	hooks    = "/v1/me/webhooks"
	watch    = "/api/wh/watch"
	history  = "/api/history/mailboxes"
	events   = "/api/audit/events"
	keys     = "/api/keys"
	refresh  = "/v1/token"
	revoke   = refresh + "/revoke"
	sendBody = `{"to":"user@recipient.test","from_domain":"example.com","subject":"test","text":"body"}`
	origin   = "https://mail.example.com"
)

func jsonBody(x any) string {
	b, err := json.Marshal(x)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func addrBody(a string) string { return jsonBody(object{"address": a}) }
func asMap(x any) object       { v, _ := x.(object); return v }
func str(x any) string         { v, _ := x.(string); return v }
func read(t *testing.T, p string) string {
	t.Helper()
	v, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	return string(v)
}

func digest(x string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(x))) }
func field(t *testing.T, d object, k string, want any) {
	t.Helper()
	if jsonBody(d[k]) != jsonBody(want) {
		t.Errorf("%s=%v, want %v", k, d[k], want)
	}
}

func required(t *testing.T, d object, k string) string {
	t.Helper()
	s := str(d[k])
	if s == "" {
		t.Fatalf("missing %s in response", k)
	}
	return s
}

func containsAll(t *testing.T, s string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(s, p) {
			t.Errorf("missing %q", p)
		}
	}
}

func excludes(t *testing.T, s string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if p != "" && strings.Contains(s, p) {
			t.Errorf("unexpected marker %q", p)
		}
	}
}

func status(t *testing.T, w *httptest.ResponseRecorder, want ...int) {
	t.Helper()
	if !slices.Contains(want, w.Code) {
		t.Fatalf("HTTP %d, want %v (body %.180s)", w.Code, want, w.Body.Bytes())
	}
	if w.Code == 204 && w.Body.Len() != 0 {
		t.Error("204 response has a body")
	}
}

func (f *fixture) call(method, path, key, body string, opts ...func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
	if strings.HasPrefix(key, "tmp_") {
		r.Header.Set("Authorization", "Bearer "+key)
	} else if key != "" {
		r.Header.Set("X-API-Key", key)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, opt := range opts {
		opt(r)
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

func (f *fixture) expect(t *testing.T, method, path, key, body string, want ...int) *httptest.ResponseRecorder {
	t.Helper()
	w := f.call(method, path, key, body)
	if strings.HasPrefix(path, events) && w.Code == 200 && !strings.Contains(w.Header().Get("Content-Type"), "json") {
		t.Fatalf("%s returned the console instead of JSON audit events", path)
	}
	if !slices.Contains(want, w.Code) {
		t.Log(method, path)
	}
	status(t, w, want...)
	if strings.HasPrefix(path, "/v1/") && w.Code != 204 && w.Code != 404 {
		d := decode(t, w)
		field(t, d, "success", w.Code < 400)
		if w.Code >= 400 {
			required(t, d, "errorCode")
			required(t, d, "error")
		}
	}
	return w
}

func (f *fixture) data(t *testing.T, method, path, key, body string, code int) object {
	t.Helper()
	d := decode(t, f.expect(t, method, path, key, body, code))
	if asMap(d["data"]) == nil {
		t.Fatalf("%s missing data object", path)
	}
	return asMap(d["data"])
}

func (f *fixture) issue(t *testing.T, key, address string, extra object) object {
	t.Helper()
	local, domain, _ := strings.Cut(address, "@")
	body := object{"localPart": local, "domain": domain}
	if address == boxC {
		body["domain"] = "example.com"
		body["subdomain"] = "x"
	}
	for k, v := range extra {
		body[k] = v
	}
	d := f.data(t, "POST", accounts, key, jsonBody(body), 201)
	field(t, d, "address", address)
	if !strings.HasPrefix(required(t, d, "token"), "tmp_") {
		t.Fatal("missing temporary token prefix")
	}
	return d
}

func (f *fixture) token(t *testing.T, a string, scopes ...string) string {
	t.Helper()
	extra := object{}
	if len(scopes) > 0 {
		extra["scopes"] = scopes
	}
	return str(f.issue(t, masterKey, a, extra)["token"])
}

func (f *fixture) restart(t *testing.T) {
	t.Helper()
	if err := f.application.Close(); err != nil {
		t.Fatal(err)
	}
	a, err := app.New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.application = a
	f.denyExternalMail()
	f.handler = a.Handler()
}

func (f *fixture) path(name string) string { return filepath.Join(f.root, name) }
func (f *fixture) watched(t *testing.T, n int) {
	t.Helper()
	field(t, decode(t, f.expect(t, "GET", "/api/wh", masterKey, "", 200)), "watched", n)
}

func (f *fixture) noRegistration(t *testing.T, a string) {
	t.Helper()
	if b, err := os.ReadFile(f.cfg.MailboxHistoryFile); err == nil {
		excludes(t, string(b), a)
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func concurrent(t *testing.T, fn func(int) int, want ...int) {
	t.Helper()
	start := make(chan struct{})
	got := make([]int, len(want))
	var wg sync.WaitGroup
	for i := range got {
		wg.Go(func() { <-start; got[i] = fn(i) })
	}
	close(start)
	wg.Wait()
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("concurrent results %v, want %v", got, want)
	}
}

func (f *fixture) clock(t *testing.T) *time.Time {
	// A per-instance clock lets retries and expiry boundaries run without sleeps.
	now := time.Now().UTC().Truncate(time.Second)
	if c, ok := any(f.application).(interface{ SetClockForTest(func() time.Time) }); ok {
		c.SetClockForTest(func() time.Time { return now })
	}
	return &now
}

func (f *fixture) fault(t *testing.T, point string) {
	t.Helper()
	if c, ok := any(f.application).(interface{ SetFaultForTest(func(string) error) }); ok {
		var hit atomic.Bool
		t.Cleanup(func() {
			if point != "" && !hit.Load() && !t.Failed() {
				t.Errorf("injected %s failure was never reached", point)
			}
		})
		c.SetFaultForTest(func(op string) error {
			if op == point {
				hit.Store(true)
				return fmt.Errorf("injected %s failure", point)
			}
			return nil
		})
	} else if point != "" {
		t.Cleanup(func() {
			if !t.Failed() {
				t.Errorf("cannot verify %s without fault injection", point)
			}
		})
	}
}

func withLimits(t *testing.T) *fixture {
	for _, name := range []string{"LOGIN", "CREATE", "READ", "SEND"} {
		t.Setenv("MAILGO_RATE_"+name, strconv.Itoa(2))
	}
	return compatibleMailbox(t)
}

func withSending(t *testing.T) *fixture {
	t.Setenv("MAILGO_SEND_ENABLED", "true")
	return newFixture(t)
}

func (f *fixture) mockSend(err error) *[3]int {
	var calls [3]int
	f.application.SetMXLookupForTest(func(string) ([]string, error) { calls[0]++; return []string{"10 mx.recipient.test."}, nil })
	f.application.SetDKIMSignerForTest(func(raw []byte, _ string) ([]byte, error) { calls[1]++; return raw, nil })
	f.application.SetRawSenderForTest(func(string, string, []string, []byte) error { calls[2]++; return err })
	return &calls
}

func setChildExpiry(t *testing.T, f *fixture, end time.Time) {
	var doc object
	if err := readJSONFile(f.keys, &doc); err != nil {
		t.Fatal(err)
	}
	asMap(doc["keys"].([]any)[0])["expires_at"] = end.Unix()
	mustWriteJSON(t, f.keys, doc)
}

func rejectStartup(t *testing.T, f *fixture, marker string) {
	t.Helper()
	a, err := app.New(f.cfg)
	if err == nil {
		_ = a.Close()
		t.Fatal("startup accepted invalid state")
	}
	containsAll(t, err.Error(), marker)
	excludes(t, err.Error(), childKey, masterKey)
}

// Mirror A only in tests that must reach a later failure (e.g. retry after 500)
// before full addressing is implemented. Isolation tests always use the decoy.
func compatibleMailbox(t *testing.T) *fixture {
	f := isolated(t)
	f.mailboxes["sam"] = f.mailboxes[boxA]
	f.sources["sam/7"] = f.sources[boxA+"/7"]
	return f
}

func (f *fixture) denyExternalMail() {
	f.application.SetMXLookupForTest(func(string) ([]string, error) { return nil, fmt.Errorf("no external DNS in tests") })
	f.application.SetRawSenderForTest(func(string, string, []string, []byte) error { return fmt.Errorf("no external mail in tests") })
}
