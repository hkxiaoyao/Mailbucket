package app_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type sink struct {
	mu              sync.Mutex
	url, id, secret string
	status          int
	received        []capturedWebhook
}

func (s *sink) respond(code int) { s.mu.Lock(); defer s.mu.Unlock(); s.status = code }
func (s *sink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var d object
	_ = json.Unmarshal(raw, &d)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.received = append(s.received, capturedWebhook{Header: r.Header.Clone(), Body: d, Raw: raw})
	if s.status == 0 {
		panic(http.ErrAbortHandler)
	}
	w.WriteHeader(s.status)
}

func (s *sink) check(t *testing.T, want ...string) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	var got []string
	for _, r := range s.received {
		if r.Body["event"] == "test" {
			got = append(got, "test")
			continue
		}
		k := str(r.Body["mailbox"]) + "/" + str(r.Body["messageId"])
		got = append(got, k)
		if k == boxA+"/7" && r.Body["verificationCode"] != "111111" && !strings.Contains(str(r.Body["text"]), "111111") {
			t.Error("missing A marker")
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("delivered %d events, want %d: %.150s vs %.150s", len(got), len(want), jsonBody(got), jsonBody(want))
	}
}

func subscribe(t *testing.T, f *fixture, code int) *sink {
	t.Helper()
	s := &sink{status: code}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	s.url = srv.URL
	d := f.data(t, "POST", hooks, masterKey, jsonBody(object{"url": s.url}), 200)
	s.id = required(t, d, "id")
	s.secret = required(t, d, "secret")
	return s
}

func cycle(t *testing.T, f *fixture) {
	t.Helper()
	if err := f.application.RunWebhookCycleForTest(); err != nil {
		t.Fatal(err)
	}
}

func retry(t *testing.T, f *fixture) {
	t.Helper()
	now := f.clock(t)
	*now = now.Add(24 * time.Hour)
	cycle(t, f)
}

func TestW01(t *testing.T) {
	f := isolated(t)
	a, b := subscribe(t, f, 202), subscribe(t, f, 204)
	for range 2 {
		f.expect(t, "POST", watch, masterKey, addrBody(boxA), 200)
	}
	f.restart(t)
	f.watched(t, 1)
	cycle(t, f)
	cycle(t, f)
	a.check(t, boxA+"/7")
	b.check(t, boxA+"/7")
}

func TestW02(t *testing.T) {
	for _, kind := range []string{"same-id", "same-time", "late", "smaller", "opaque"} {
		t.Run(kind, func(t *testing.T) {
			f := isolated(t)
			s := subscribe(t, f, 200)
			f.token(t, boxA)
			cycle(t, f)
			want := []string{boxA + "/7"}
			if kind == "same-id" {
				f.token(t, boxB)
				want = append(want, boxB+"/7", boxB+"/8")
			} else {
				id := map[string]string{"late": "11", "same-time": "10", "smaller": "1", "opaque": "msg-a"}[kind]
				stamp := int64(1700000007000)
				if kind == "late" {
					stamp--
				}
				f.seedMailbox(boxA, append(f.mailboxes[boxA], object{"id": id, "mailbox": boxA, "posix-millis": stamp, "to": []string{boxA}}))
				want = append(want, boxA+"/"+id)
			}
			cycle(t, f)
			cycle(t, f)
			s.check(t, want...)
		})
	}
}

func TestW03(t *testing.T) {
	for _, n := range []int{0, 201} {
		t.Run(textID(n), func(t *testing.T) {
			f := compatibleMailbox(t)
			s := subscribe(t, f, 204)
			f.token(t, boxA)
			rows := f.mailboxes[boxA]
			want := []string{boxA + "/7"}
			for i := range n {
				id := textID(100 + i)
				rows = append(rows, object{"id": id, "mailbox": boxA, "to": []string{boxA}})
				want = append(want, boxA+"/"+id)
			}
			f.seedMailbox(boxA, rows)
			f.mailboxes["sam"] = rows
			cycle(t, f)
			s.check(t, want...)
			f.seedMailbox(boxA, append(rows, object{"id": 8, "mailbox": boxA, "to": []string{boxA}}))
			f.restart(t)
			cycle(t, f)
			f.restart(t)
			cycle(t, f)
			s.check(t, append(want, boxA+"/8")...)
		})
	}
}

func TestW04(t *testing.T) {
	f := compatibleMailbox(t)
	a, b := subscribe(t, f, 202), subscribe(t, f, 500)
	f.token(t, boxA)
	f.token(t, boxC)
	f.mailboxes["sam"] = append(f.mailboxes["sam"], f.mailboxes[boxC]...)
	cycle(t, f)
	a.check(t, boxA+"/7", boxC+"/9")
	b.check(t, boxA+"/7", boxC+"/9")
	b.respond(204)
	f.restart(t)
	retry(t, f)
	cycle(t, f)
	a.check(t, boxA+"/7", boxC+"/9")
	b.check(t, boxA+"/7", boxC+"/9", boxA+"/7", boxC+"/9")
}

func TestW05(t *testing.T) {
	for _, point := range []string{"queue.write", "queue.before_send"} {
		t.Run(point, func(t *testing.T) {
			f := compatibleMailbox(t)
			s := subscribe(t, f, 202)
			f.token(t, boxA)
			f.fault(t, point)
			if f.application.RunWebhookCycleForTest() == nil {
				t.Error("queue failure was not reported")
			}
			s.check(t)
			if point == "queue.before_send" {
				f.seedMailbox(boxA, nil)
				f.mailboxes["sam"] = nil
			}
			f.restart(t)
			retry(t, f)
			cycle(t, f)
			s.check(t, boxA+"/7")
		})
	}
}

func TestW06(t *testing.T) {
	for _, point := range []string{"disconnect", "queue.ack"} {
		t.Run(point, func(t *testing.T) {
			f := compatibleMailbox(t)
			s := subscribe(t, f, 202)
			f.token(t, boxA)
			if point == "disconnect" {
				s.respond(0)
			} else {
				f.fault(t, point)
			}
			_ = f.application.RunWebhookCycleForTest()
			s.check(t, boxA+"/7")
			s.respond(204)
			f.restart(t)
			retry(t, f)
			cycle(t, f)
			s.check(t, boxA+"/7", boxA+"/7")
			seen := map[string]bool{}
			for _, row := range s.received {
				id := required(t, row.Body, "deliveryId")
				seen[id] = true
				if row.Header.Get("X-YYDS-Delivery") != id {
					t.Error("delivery header differs from body")
				}
				containsAll(t, read(t, f.deliveries), id)
			}
			if len(seen) != 1 || string(s.received[0].Raw) != string(s.received[1].Raw) {
				t.Fatal("retry changed delivery identity or body")
			}
		})
	}
}

func TestW07(t *testing.T) {
	for _, kind := range []string{"429", "500", "connection", "timeout", "tls"} {
		t.Run(kind, func(t *testing.T) {
			f := compatibleMailbox(t)
			s := subscribe(t, f, map[string]int{"429": 429, "500": 500}[kind])
			f.token(t, boxA)
			if kind == "timeout" || kind == "tls" {
				f.fault(t, "webhook."+kind)
			}
			_ = f.application.RunWebhookCycleForTest()
			first := read(t, f.deliveries)
			containsAll(t, first, s.id, `"error"`)
			excludes(t, first, s.secret)
			cycle(t, f)
			if read(t, f.deliveries) != first {
				t.Error("immediate retry without backoff")
			}
			d := f.data(t, "GET", hooks+"/"+s.id+"/deliveries", masterKey, "", 200)
			containsAll(t, jsonBody(d), "pending")
			s.respond(202)
			f.restart(t)
			retry(t, f)
			cycle(t, f)
			n := len(s.received)
			if n < 1 || n > 2 {
				t.Errorf("expected a successful retry, got %d attempts", n)
			}
			var log object
			if err := readJSONFile(f.deliveries, &log); err != nil {
				t.Fatal(err)
			}
			rows, _ := log["deliveries"].([]any)
			if len(rows) == 0 || asMap(rows[0])["success"] != true {
				t.Error("no confirmed retry")
			}
		})
	}
}

func TestW08(t *testing.T) {
	for _, kind := range []string{"scan", "missing", "conflict", "concurrent"} {
		t.Run(kind, func(t *testing.T) {
			f := compatibleMailbox(t)
			s := subscribe(t, f, 200)
			f.token(t, boxA)
			if kind == "concurrent" {
				concurrent(t, func(int) int {
					if f.application.RunWebhookCycleForTest() != nil {
						return 1
					}
					return 0
				}, 0, 0)
			} else {
				m := f.mailboxes[boxA][0]
				switch kind {
				case "missing":
					delete(m, "id")
				case "conflict":
					m["mailbox"] = boxB
				case "scan":
					f.fault(t, "mailbox.scan")
				}
				if f.application.RunWebhookCycleForTest() == nil {
					t.Error("bad upstream scan not reported")
				}
				s.check(t)
				m["id"] = 7
				m["mailbox"] = boxA
				f.fault(t, "")
				cycle(t, f)
			}
			s.check(t, boxA+"/7")
		})
	}
}

func TestW09(t *testing.T) {
	for _, action := range []string{"disable", "delete", "filter", "account", "domain", "url"} {
		t.Run(action, func(t *testing.T) {
			f := compatibleMailbox(t)
			s := subscribe(t, f, 500)
			other := subscribe(t, f, 200)
			f.token(t, boxA)
			_ = f.application.RunWebhookCycleForTest()
			p := hooks + "/" + s.id
			switch action {
			case "disable":
				f.expect(t, "PATCH", p, masterKey, `{"isActive":false}`, 200)
			case "delete":
				f.expect(t, "DELETE", p, masterKey, "", 204)
			case "filter":
				f.expect(t, "PATCH", p, masterKey, `{"events":["test"]}`, 200)
			case "account":
				f.expect(t, "DELETE", accounts+"/"+boxA, masterKey, "", 204)
			case "domain":
				f.expect(t, "PUT", "/api/domains/example.com", masterKey, `{"enabled":false}`, 200)
			case "url":
				f.expect(t, "PATCH", p, masterKey, jsonBody(object{"url": other.url}), 200)
			}
			f.seedMailbox(boxA, nil)
			f.mailboxes["sam"] = f.mailboxes[boxB]
			f.token(t, boxB)
			s.respond(204)
			retry(t, f)
			other.check(t, boxA+"/7", boxB+"/7", boxB+"/8")
			if action == "account" || action == "domain" {
				s.check(t, boxA+"/7", boxB+"/7", boxB+"/8")
			} else {
				s.check(t, boxA+"/7")
			}
			if action == "delete" {
				d := f.data(t, "POST", hooks, masterKey, jsonBody(object{"url": s.url}), 200)
				if d["id"] == s.id {
					t.Error("reused subscription ID")
				}
			}
		})
	}
}

func TestW10(t *testing.T) {
	for _, api := range []string{hooks, "/api/wh"} {
		t.Run(api, func(t *testing.T) {
			f := compatibleMailbox(t)
			s := subscribe(t, f, 202)
			f.token(t, boxA)
			old := s.secret
			for i := range 2 {
				if i > 0 {
					s.secret = required(t, f.data(t, "POST", hooks+"/"+s.id+"/rotate-secret", masterKey, "", 200), "secret")
					if s.secret == old {
						t.Fatal("unchanged secret")
					}
				}
				f.expect(t, "POST", api+"/"+s.id+"/test", masterKey, "", 200)
				if len(s.received) != i+1 {
					t.Fatal("manual delivery missing")
				}
				r := s.received[i]
				mac := hmac.New(sha256.New, []byte(s.secret))
				mac.Write([]byte(r.Header.Get("X-YYDS-Timestamp") + "."))
				mac.Write(r.Raw)
				if r.Header.Get("X-YYDS-Signature") != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
					t.Error("wrong signing secret")
				}
			}
			for _, path := range []string{api, hooks + "/" + s.id + "/deliveries"} {
				excludes(t, f.expect(t, "GET", path, masterKey, "", 200).Body.String(), old, s.secret)
			}
			f.expect(t, "POST", api+"/missing/test", masterKey, "", 404)
			cycle(t, f)
			s.check(t, "test", "test", boxA+"/7")
		})
	}
}

func TestW11(t *testing.T) {
	f := compatibleMailbox(t)
	s := subscribe(t, f, 202)
	f.mustWriteHistoryMailboxes(t, []object{{"id": "old", "address": boxA}})
	mustWriteJSON(t, f.deliveries, object{"deliveries": []object{{"webhookId": s.id, "messageId": "7", "success": true}}})
	f.restart(t)
	cycle(t, f)
	s.check(t)
	f.watched(t, 0)
	containsAll(t, f.expect(t, "GET", "/api/wh", masterKey, "", 200).Body.String(), "reconfirm")
	f.expect(t, "POST", watch, masterKey, addrBody(boxA), 200)
	cycle(t, f)
	s.check(t, boxA+"/7")
}
