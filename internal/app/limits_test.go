package app_test

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hkxiaoyao/Mailbucket/internal/app"
)

func limited(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	status(t, w, 429)
	if n, err := strconv.Atoi(w.Header().Get("Retry-After")); err != nil || n <= 0 {
		t.Error("missing positive Retry-After")
	}
}

func TestR01(t *testing.T) {
	for _, kind := range []string{"POST", "GET", "api", "session"} {
		t.Run(kind, func(t *testing.T) {
			f := withLimits(t)
			now := f.clock(t)
			if kind == "session" {
				s := f.login(t, masterKey)
				for range 4 {
					status(t, f.call("GET", "/auth", "", "", s.use), 200)
				}
				f.login(t, masterKey)
				return
			}
			path := "/auth"
			if kind == "api" {
				path = keys
			}
			for range 2 {
				f.expect(t, "GET", path, "wrong", "", 401)
			}
			var w *httptest.ResponseRecorder
			if kind == "POST" {
				w = f.call("POST", "/auth", "", jsonBody(object{"password": masterKey}), sameOrigin)
			} else {
				w = f.call("GET", "/auth", masterKey, "")
			}
			limited(t, w)
			*now = now.Add(time.Minute)
			f.expect(t, "GET", "/auth", masterKey, "", 200)
		})
	}
}

func TestR02(t *testing.T) {
	for _, p := range []string{history, watch, accounts} {
		t.Run(p, func(t *testing.T) {
			f := withLimits(t)
			f.token(t, boxA)
			f.expect(t, "POST", accounts+"/wildcard", masterKey, "", 201)
			w := f.call("POST", p, masterKey, addrBody(boxB))
			f.watched(t, 2)
			f.noRegistration(t, boxB)
			excludes(t, w.Body.String(), "tmp_")
			limited(t, w)
		})
	}
	t.Run("ui-once", func(t *testing.T) {
		f := withLimits(t)
		f.expect(t, "POST", history, masterKey, addrBody(boxA), 200)
		f.token(t, boxB)
		limited(t, f.call("POST", watch, masterKey, addrBody(boxC)))
	})
}

func exhaust(t *testing.T, f *fixture, key string) {
	t.Helper()
	f.expect(t, "GET", msgPath("", boxA), key, "", 200)
	f.expect(t, "GET", msgPath("/7", boxA), key, "", 200)
}

func TestR03(t *testing.T) {
	for _, p := range []string{source(boxA, "7"), msgPath("/next", boxA), "/v1/inboxes/" + boxA + "/messages", accounts + "/" + boxA, "/api/audit/mailbox/" + boxA} {
		t.Run(p, func(t *testing.T) {
			f := withLimits(t)
			exhaust(t, f, masterKey)
			f.calls = nil
			defer f.checkCalls(t)
			limited(t, f.call("GET", p, masterKey, ""))
		})
	}
	t.Run("long-poll", func(t *testing.T) {
		f := withLimits(t)
		f.expect(t, "GET", msgPath("/next", "empty@example.com")+"&wait=1", masterKey, "", 204)
		f.expect(t, "GET", msgPath("", boxA), masterKey, "", 200)
		limited(t, f.call("GET", msgPath("", boxA), masterKey, ""))
	})
}

func smtpSession(t *testing.T, f *fixture, key string) *smtp.Client {
	t.Helper()
	cert, priv := makeTestCertificate(t, f.root)
	s, e := f.application.NewSMTPServer(app.SMTPConfig{Addr: "127.0.0.1:0", Domain: "mail.example.com", CertFile: cert, KeyFile: priv})
	if e != nil {
		t.Fatal(e)
	}
	ln, e := tls.Listen("tcp", "127.0.0.1:0", s.TLSConfig())
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = s.Serve(ln) }()
	t.Cleanup(func() { _ = s.Close(); _ = ln.Close(); <-done })
	c := dialSMTPSSL(t, ln.Addr().String())
	t.Cleanup(func() { _ = c.Close() })
	if e = c.Auth(smtp.PlainAuth("", "test", key, "mail.example.com")); e != nil {
		t.Fatal(e)
	}
	return c
}

func submit(c *smtp.Client) error {
	if err := c.Mail("sam@example.com"); err != nil {
		return err
	}
	if err := c.Rcpt("user@recipient.test"); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err = w.Write([]byte("Subject: test\r\n\r\nbody\r\n")); err != nil {
		return err
	}
	return w.Close()
}

func TestR04(t *testing.T) {
	for _, via := range []string{"smtp", "http"} {
		t.Run(via, func(t *testing.T) {
			t.Setenv("MAILGO_SEND_ENABLED", "true")
			f := withLimits(t)
			count := f.mockSend(nil)
			for range 2 {
				f.expect(t, "POST", "/send", masterKey, sendBody, 200)
			}
			before := *count
			if via == "smtp" {
				if err := submit(smtpSession(t, f, masterKey)); err == nil || !strings.HasPrefix(err.Error(), "452") {
					t.Errorf("SMTP expected 452, got %v", err)
				}
			} else {
				limited(t, f.call("POST", "/send", masterKey, sendBody))
			}
			if *count != before {
				t.Error("blocked mail performed DNS, signing or delivery")
			}
		})
	}
}

func from(ip string) func(*http.Request) {
	return func(r *http.Request) { r.RemoteAddr = ip + ":1234" }
}

func TestR05(t *testing.T) {
	t.Setenv("MAILGO_SEND_ENABLED", "true")
	f := withLimits(t)
	f.mockSend(nil)
	exhaust(t, f, masterKey)
	w := f.call("GET", msgPath("", boxA), masterKey, "")
	if w.Code != 429 {
		t.Error("read bucket not exhausted")
	}
	f.expect(t, "GET", "/auth", masterKey, "", 200)
	f.token(t, boxB)
	f.expect(t, "POST", "/send", masterKey, sendBody, 200)
	status(t, f.call("GET", msgPath("", boxB), childKey, "", from("192.0.2.5")), 200)
}

func TestR06(t *testing.T) {
	for _, kind := range []string{"jti", "session", "ip", "spoof", "trusted", "invalid"} {
		t.Run(kind, func(t *testing.T) {
			if kind == "trusted" || kind == "invalid" {
				t.Setenv("MAILGO_TRUSTED_PROXIES", "192.0.2.0/24")
			}
			f := withLimits(t)
			var w *httptest.ResponseRecorder
			switch kind {
			case "jti":
				exhaust(t, f, f.token(t, boxA))
				w = f.call("GET", msgPath("", boxA), f.token(t, boxA), "", from("198.51.100.10"))
			case "session":
				exhaust(t, f, masterKey)
				w = f.call("GET", msgPath("", boxA), "", "", from("198.51.100.10"), f.login(t, masterKey).use)
			case "ip":
				exhaust(t, f, masterKey)
				w = f.call("GET", msgPath("", boxA), masterKey, "", from("198.51.100.10"))
			default:
				exhaust(t, f, masterKey)
				w = f.call("GET", msgPath("", boxB), childKey, "", func(r *http.Request) {
					r.Header.Set("X-Real-IP", "198.51.100.10")
					r.Header.Set("X-Forwarded-For", "198.51.100.10, 192.0.2.1")
					if kind == "invalid" {
						r.Header.Set("X-Forwarded-For", "bad")
						r.Header.Set("X-Real-IP", "bad")
					}
				})
			}
			if kind == "trusted" {
				status(t, w, 200)
			} else {
				limited(t, w)
			}
		})
	}
}

func TestR07(t *testing.T) {
	t.Run("window", func(t *testing.T) {
		f := withLimits(t)
		now := f.clock(t)
		p := msgPath("", boxA)
		f.expect(t, "GET", p, masterKey, "", 200)
		concurrent(t, func(int) int { return f.call("GET", p, masterKey, "").Code }, 200, 429)
		*now = now.Add(59 * time.Second)
		limited(t, f.call("GET", p, masterKey, ""))
		*now = now.Add(time.Second)
		f.expect(t, "GET", p, masterKey, "", 200)
	})
	for _, v := range []string{"0", "-1", "bad"} {
		t.Run(v, func(t *testing.T) { f := newFixture(t); t.Setenv("MAILGO_RATE_LOGIN", v); rejectStartup(t, f, "") })
	}
}

func TestD08(t *testing.T) {
	t.Setenv("MAILGO_SEND_ENABLED", "")
	f := newFixture(t)
	count := f.mockSend(nil)
	cert, key := makeTestCertificate(t, f.root)
	if _, err := f.application.NewSMTPServer(app.SMTPConfig{Addr: "127.0.0.1:0", Domain: "mail.example.com", CertFile: cert, KeyFile: key}); err == nil {
		t.Error("submission enabled by default")
	}
	w := f.call("POST", "/send", masterKey, sendBody)
	if *count != [3]int{} {
		t.Errorf("disabled send performed %v", *count)
	}
	var doc object
	if err := readJSONFile("../../data/domains.example.json", &doc); err != nil {
		t.Fatal(err)
	}
	field(t, doc, "sending", []string{})
	containsAll(t, read(t, f.cfg.UIFile), "发件已禁用")
	status(t, w, 403)
}

func TestD10(t *testing.T) {
	f := withSending(t)
	calls := f.mockSend(nil)
	f.expect(t, "POST", "/send", masterKey, sendBody, 200)
	if *calls != [3]int{1, 1, 1} {
		t.Errorf("MX, signing, send = %v", *calls)
	}
	containsAll(t, read(t, f.sendLog), "recipient.test", "ok")
}

func TestD11(t *testing.T) {
	for _, kind := range []string{"disabled", "unverified", "scope", "revoked", "address", "header", "attachment", "mx", "delivery"} {
		t.Run(kind, func(t *testing.T) {
			f := withSending(t)
			key, body, want := masterKey, sendBody, 403
			var fail error
			if kind == "delivery" {
				fail = errors.New("refused")
				want = 502
			}
			if kind == "unverified" {
				unverify(t, f)
			}
			calls := f.mockSend(fail)
			switch kind {
			case "disabled":
				body = strings.Replace(body, "example.com", "example.net", 1)

			case "scope":
				key = childKey
			case "revoked":
				k := f.makeKey(t, "example.com")
				c := smtpSession(t, f, str(k["value"]))
				f.expect(t, "DELETE", keys+"/"+str(k["id"]), masterKey, "", 200)
				if err := submit(c); err == nil || !strings.HasPrefix(err.Error(), "5") || calls[2] != 0 {
					t.Errorf("revoked SMTP result %v, deliveries %d", err, calls[2])
				}
				return
			case "address":
				body = `{"to":"invalid"}`
				want = 400
			case "header":
				body = `{"to":"user@recipient.test","subject":"inject\r\nInvalid: true"}`
				want = 400
			case "attachment":
				body = `{"to":"user@recipient.test","attachments":[{"filename":"bad","content_type":"text/plain","data_base64":"!!!"}]}`
				want = 400
			case "mx":
				f.application.SetMXLookupForTest(func(string) ([]string, error) { return nil, errors.New("no MX") })
				want = 400
			}
			w := f.call("POST", "/send", key, body)
			if want != 502 && calls[2] != 0 {
				t.Error("invalid submission sent")
			}
			excludes(t, read(t, f.sendLog), `"ok"`)
			status(t, w, want)
		})
	}
}
