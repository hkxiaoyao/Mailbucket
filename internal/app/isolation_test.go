package app_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	boxA   = "sam@example.com"
	boxB   = "sam@example.net"
	boxC   = "sam@x.example.com"
	ibPath = "/api/v1/mailbox/"
)

func msgPath(suffix, addr string) string {
	return "/v1/messages" + suffix + "?address=" + url.QueryEscape(addr)
}

func isolated(t *testing.T) *fixture {
	f := newFixture(t)
	for _, box := range []struct {
		address, code string
		ids           []int
	}{
		{boxA, "111111", []int{7}}, {boxB, "222222", []int{7, 8}}, {boxC, "333333", []int{9}}, {"sam", "999999", []int{99}},
	} {
		var rows []map[string]any
		for _, id := range box.ids {
			m := messageFixture(id, 1700000000000+int64(id)*1000, box.address+" verification code "+box.code, "sender@example.org", "body "+box.code)
			m["mailbox"] = box.address
			m["to"] = []any{box.address}
			m["attachments"] = []any{map[string]any{"filename": box.code + ".txt"}}
			rows = append(rows, m)
		}
		f.seedMailbox(box.address, rows)
	}
	return f
}

func checkList(t *testing.T, f *fixture, path string, total, unread int, ids ...string) {
	t.Helper()
	w := request(t, f.handler, "GET", path, masterKey, "", "")
	data, _ := decode(t, w)["data"].(map[string]any)
	rows, ok := data["messages"].([]any)
	var got []string
	for _, row := range rows {
		got = append(got, fmt.Sprint(row.(map[string]any)["id"]))
	}
	if w.Code != 200 || !ok || !slices.Equal(got, ids) || data["total"] != float64(total) || data["unreadCount"] != float64(unread) {
		t.Errorf("%s: status %d ids %v total %v unread %v, want 200 %v %d %d", path, w.Code, got, data["total"], data["unreadCount"], ids, total, unread)
	}
}

func (f *fixture) checkCalls(t *testing.T, want ...string) {
	t.Helper()
	f.ibMu.Lock()
	defer f.ibMu.Unlock()
	if !slices.Equal(f.calls, want) {
		t.Errorf("Inbucket requests %q, want %q", f.calls, want)
	}
	f.calls = nil
}

func TestM01(t *testing.T) {
	f := isolated(t)
	checkList(t, f, msgPath("", boxA), 1, 1, "7")
	checkList(t, f, msgPath("", boxB), 2, 2, "8", "7")
	f.checkCalls(t, "GET "+ibPath+boxA, "GET "+ibPath+boxB)
}

func TestM02(t *testing.T) {
	f := isolated(t)
	d := f.data(t, "GET", msgPath("/7", boxA), masterKey, "", 200)
	field(t, d, "text", "body 111111")
	field(t, d, "verificationCode", "111111")
	field(t, d, "inboxId", boxA)
	containsAll(t, jsonBody(d["attachments"]), "111111.txt")
	f.checkCalls(t, "GET "+ibPath+boxA+"/7")
}

func source(a, id string) string { return "/v1/sources/" + id + "?address=" + url.QueryEscape(a) }
func TestM03(t *testing.T) {
	f := isolated(t)
	field(t, f.data(t, "GET", source(boxA, "7"), masterKey, "", 200), "data", f.sources[boxA+"/7"])
	f.checkCalls(t, "GET "+ibPath+boxA+"/7/source")
}

func TestM04(t *testing.T) {
	f := isolated(t)
	f.expect(t, "DELETE", msgPath("/7", boxA), masterKey, "", 204)
	f.checkCalls(t, "DELETE "+ibPath+boxA+"/7")
	field(t, f.data(t, "GET", msgPath("/7", boxB), masterKey, "", 200), "text", "body 222222")
	field(t, f.data(t, "GET", source(boxB, "7"), masterKey, "", 200), "data", f.sources[boxB+"/7"])
	checkList(t, f, msgPath("", boxB), 2, 2, "8", "7")
}

func TestM05(t *testing.T) {
	f := isolated(t)
	a, b := f.token(t, boxA), f.token(t, boxB)
	f.token(t, boxC)
	f.expect(t, "PATCH", msgPath("/7", boxA), masterKey, "", 200)
	if err := os.MkdirAll(f.cfg.HistoryArchiveDir, 0700); err != nil {
		t.Fatal(err)
	}
	archive := f.cfg.HistoryArchiveDir + "/saved.eml"
	mustWrite(t, archive, "archived", 0600)
	f.expect(t, "DELETE", accounts+"/"+boxA, masterKey, "", 204)
	f.checkCalls(t, "DELETE "+ibPath+boxA)
	f.watched(t, 2)
	f.expect(t, "GET", me, a, "", 401)
	f.expect(t, "GET", me, b, "", 200)
	checkList(t, f, msgPath("", boxB), 2, 2, "8", "7")
	checkList(t, f, msgPath("", boxC), 1, 1, "9")
	if read(t, archive) != "archived" {
		t.Error("archive modified")
	}
	if len(f.mailboxes[boxA]) != 0 {
		t.Fatal("A not cleared")
	}
	f.seedMailbox(boxA, []object{{"id": 7, "mailbox": boxA}})
	checkList(t, f, msgPath("", boxA), 1, 1, "7")
}

func TestM06(t *testing.T) {
	for _, path := range []string{me, accounts + "/" + boxA, accounts + "/" + hexAddress(boxA), "/v1/inboxes/" + boxA, "/v1/inboxes/" + hexAddress(boxA)} {
		t.Run(path, func(t *testing.T) {
			f := isolated(t)
			k := masterKey
			if path == me {
				k = f.token(t, boxA)
			}
			d := f.data(t, "GET", path, k, "", 200)
			field(t, d, "address", boxA)
			field(t, d, "messageCount", 1)
			f.checkCalls(t, "GET "+ibPath+boxA)
		})
	}
}

func TestM07(t *testing.T) {
	for _, id := range []string{boxC, hexAddress(boxC)} {
		t.Run(id, func(t *testing.T) { checkList(t, isolated(t), "/v1/inboxes/"+id+"/messages", 1, 1, "9") })
	}
	t.Run("limit", func(t *testing.T) { checkList(t, isolated(t), "/v1/inboxes/"+boxB+"/messages?limit=1", 2, 2, "8") })
}

func TestM08(t *testing.T) {
	f := isolated(t)
	p := msgPath("/next", boxA) + "&wait=0"
	d := f.data(t, "GET", p, masterKey, "", 200)
	field(t, d, "inboxAddress", boxA)
	field(t, asMap(d["message"]), "id", "7")
	f.expect(t, "GET", p, masterKey, "", 204)
	checkList(t, f, msgPath("", boxA), 1, 0, "7")
	checkList(t, f, msgPath("", boxB), 2, 2, "8", "7")
}

func TestM09(t *testing.T) {
	f := isolated(t)
	for i, body := range []string{"", `{"seen":false}`} {
		field(t, f.data(t, "PATCH", msgPath("/7", boxA), masterKey, body, 200), "seen", i == 0)
		checkList(t, f, msgPath("", boxA), 1, i, "7")
		checkList(t, f, msgPath("", boxB)+"&seen=false", 2, 2, "8", "7")
	}
}

func TestM10(t *testing.T) {
	f := isolated(t)
	for _, n := range []int{2, 0} {
		d := f.data(t, "POST", "/v1/messages/mark-read", masterKey, addrBody(boxB), 200)
		field(t, d, "mailbox", boxB)
		field(t, d, "updated", n)
		field(t, d, "alreadySeen", 2-n)
	}
	checkList(t, f, msgPath("", boxA), 1, 1, "7")
}

func TestM11(t *testing.T) {
	for _, a := range []string{boxA, "sam"} {
		t.Run(a, func(t *testing.T) {
			f := isolated(t)
			p := "/api/audit/mailbox/" + a
			if a == "sam" {
				defer f.checkCalls(t)
				f.expect(t, "GET", p, masterKey, "", 400)
				return
			}
			w := f.expect(t, "GET", p, masterKey, "", 200)
			rows, _ := decode(t, w)["data"].([]any)
			if len(rows) != 1 || asMap(rows[0])["mailbox"] != boxA {
				t.Error("wrong audit mailbox")
			}
			f.checkCalls(t, "GET "+ibPath+boxA)
		})
	}
}

func TestM12(t *testing.T) {
	for _, a := range []string{boxB, "absent"} {
		t.Run(a, func(t *testing.T) {
			f := isolated(t)
			m := f.mailboxes[boxA][0]
			if a == "absent" {
				delete(m, "to")
			} else {
				m["to"] = []string{boxB}
			}
			field(t, f.data(t, "GET", msgPath("/7", boxA), masterKey, "", 200), "inboxId", boxA)
			sink := subscribe(t, f, 202)
			f.token(t, boxA)
			cycle(t, f)
			sink.check(t, boxA+"/7")
		})
	}
}

func TestM13(t *testing.T) {
	for _, a := range []string{boxB, "sam"} {
		for _, path := range []string{msgPath("", boxA), accounts + "/" + boxA, msgPath("/7", boxA)} {
			t.Run(a+path, func(t *testing.T) {
				f := isolated(t)
				f.mailboxes[boxA][0]["mailbox"] = a
				w := f.call("GET", path, masterKey, "")
				excludes(t, w.Body.String(), "111111", "999999")
				status(t, w, 502)
				if len(f.calls) != 1 || !strings.Contains(f.calls[0], ibPath+boxA) {
					t.Errorf("unexpected retries: %v", f.calls)
				}
			})
		}
	}
}

func TestM14(t *testing.T) {
	for _, a := range []string{url.QueryEscape(" SAM@Example.COM "), url.QueryEscape(boxA)} {
		t.Run(a, func(t *testing.T) {
			f := isolated(t)
			k := f.token(t, boxA, "read", "seen", "watch")
			f.expect(t, "PATCH", "/v1/messages/7?address="+a, k, "", 200)
			f.expect(t, "POST", watch, k, addrBody(" SAM@Example.COM "), 200)
			f.watched(t, 1)
			checkList(t, f, "/v1/messages?address="+a, 1, 0, "7")
			f.checkCalls(t, "GET "+ibPath+boxA)
		})
	}
}

func TestM15(t *testing.T) {
	for _, a := range []string{"", "sam", "sam@@example.com", "sam@x..com", "sam/x@example.com", "sam\\x@example.com", "sam%40example.com", "sam+tag@example.com"} {
		t.Run("address_"+a, func(t *testing.T) {
			f := isolated(t)
			defer f.checkCalls(t)
			if strings.Contains(a, "+") {
				f.expect(t, "POST", accounts, masterKey, addrBody(a), 400)
				f.watched(t, 0)
				return
			}
			w := f.expect(t, "GET", msgPath("", a), masterKey, "", 400)
			if a == "" {
				field(t, decode(t, w), "errorCode", "missing_address")
			}
		})
	}
}

func TestM16(t *testing.T) {
	for _, op := range []struct{ method, path, body string }{
		{"GET", msgPath("", boxA) + "&address=" + boxB, ""}, {"GET", "/v1/inboxes/" + boxA + "/messages?address=" + boxB, ""},
		{"POST", msgPath("/mark-read", boxA), addrBody(boxB)}, {"DELETE", accounts + "/" + boxA + "?address=" + boxB, addrBody(boxC)},
	} {
		t.Run(op.path, func(t *testing.T) {
			f := isolated(t)
			defer f.checkCalls(t)
			f.expect(t, op.method, op.path, masterKey, op.body, 400)
		})
	}
}

func TestM17(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		f := isolated(t)
		f.seedMailbox("empty@example.com", []object{})
		checkList(t, f, msgPath("", "empty@example.com"), 0, 0)
		f.checkCalls(t, "GET "+ibPath+"empty@example.com")
	})
	for _, p := range []string{"GET " + msgPath("/8", boxA), "DELETE " + msgPath("/8", boxA), "GET " + source(boxA, "8")} {
		t.Run(p, func(t *testing.T) {
			f := isolated(t)
			m, path, _ := strings.Cut(p, " ")
			f.expect(t, m, path, masterKey, "", 404)
			if len(f.mailboxes[boxB]) != 2 {
				t.Error("B changed")
			}
			if len(f.calls) != 1 || !strings.Contains(f.calls[0], ibPath+boxA+"/8") {
				t.Errorf("lookup: %v", f.calls)
			}
		})
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (fn roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }
func TestM18(t *testing.T) {
	for _, tc := range []struct{ name, path string }{
		{"disconnect", msgPath("", boxA)}, {"5xx", accounts + "/" + boxA}, {"redirect", msgPath("", boxA)}, {"bad-json", msgPath("/7", boxA)},
		{"oversize", source(boxA, "7")}, {"interrupted", source(boxA, "7")}, {"timeout", msgPath("", boxA)}, {"delete", msgPath("/7", boxA)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := isolated(t)
			var hits atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				switch tc.name {
				case "disconnect":
					panic(http.ErrAbortHandler)
				case "redirect":
					http.Redirect(w, r, "/redirected", 302)
				case "bad-json":
					fmt.Fprint(w, "{")
				case "oversize":
					fmt.Fprint(w, strings.Repeat("s", 32<<20)+"x")
				case "interrupted":
					w.Header().Set("Content-Length", "100")
					fmt.Fprint(w, "short")
				default:
					w.WriteHeader(503)
				}
			}))
			defer s.Close()
			f.cfg.InbucketURL = s.URL
			f.restart(t)
			want := 502
			method := "GET"
			if tc.name == "delete" {
				method = "DELETE"
			}
			if tc.name == "timeout" {
				old := http.DefaultTransport
				defer func() { http.DefaultTransport = old }()
				http.DefaultTransport = roundTrip(func(*http.Request) (*http.Response, error) { return nil, context.DeadlineExceeded })
				want = 504
			}
			w := f.call(method, tc.path, masterKey, "")
			if hits.Load() > 1 {
				t.Errorf("followed redirects: %d requests", hits.Load())
			}
			status(t, w, want)
		})
	}
}

func TestM19(t *testing.T) {
	for _, stage := range []string{"upstream", "local"} {
		t.Run(stage, func(t *testing.T) {
			t.Setenv("MAILGO_ADDRESS_QUOTA", "1")
			f := isolated(t)
			token := f.token(t, boxA)
			if stage == "upstream" {
				f.inbucket.Close()
			} else {
				f.fault(t, "account.commit")
			}
			w := f.call("DELETE", accounts+"/"+boxA, masterKey, "")
			if stage == "upstream" {
				status(t, w, 502)
				f.watched(t, 1)
				f.expect(t, "GET", "/auth", token, "", 200)
				f.expect(t, "POST", accounts, masterKey, addrBody(boxB), 429)
			} else {
				status(t, w, 503)
				f.expect(t, "GET", me, token, "", 401, 503)
				f.restart(t)
				f.expect(t, "GET", me, token, "", 401)
				f.token(t, boxB)
				f.expect(t, "POST", accounts, masterKey, addrBody(boxA), 429)
			}
		})
	}
}

func TestM23(t *testing.T) {
	for _, id := range []string{"%2e", "%2e%2e", "a%2fb", "%00", "%0a", hexAddress("sam")} {
		t.Run(id, func(t *testing.T) {
			f := isolated(t)
			p := msgPath("/"+id, boxA)
			if id == hexAddress("sam") {
				p = "/v1/inboxes/" + id + "/messages"
			}
			defer f.checkCalls(t)
			f.expect(t, "GET", p, masterKey, "", 400, 404)
		})
	}
}
