package app_test

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

const domainAPI = "/api/domains/example.com"
const proofs = "domain_verification.json"

func quota(t *testing.T) *fixture {
	t.Setenv("MAILGO_ADDRESS_QUOTA", "2")
	return isolated(t)
}

func full(t *testing.T) *fixture { f := quota(t); f.token(t, boxA); f.token(t, boxB); return f }
func TestQ01(t *testing.T) {
	f := quota(t)
	a := f.token(t, boxA)
	f.token(t, boxB)
	if f.token(t, boxA) == a {
		t.Error("duplicate registration reused token")
	}
	f.watched(t, 2)
	f.expect(t, "POST", accounts, masterKey, addrBody(boxC), 429)
}

func TestQ02(t *testing.T) {
	console(t, "Q02", "quota-ui")
	for _, p := range []string{accounts, "random", watch, history} {
		t.Run(p, func(t *testing.T) {
			f := full(t)
			body := addrBody(boxC)
			if p == "random" {
				p = accounts
				body = ""
			}
			w := f.call("POST", p, masterKey, body)
			f.watched(t, 2)
			f.noRegistration(t, boxC)
			excludes(t, w.Body.String(), "tmp_")
			status(t, w, 429)
			containsAll(t, w.Body.String(), "quota_exceeded")
		})
	}
}

func historyID(t *testing.T, f *fixture, a string) string {
	t.Helper()
	items, _ := f.data(t, "GET", history, masterKey, "", 200)["items"].([]any)
	for _, v := range items {
		if asMap(v)["address"] == a {
			return required(t, asMap(v), "id")
		}
	}
	t.Fatal("missing mailbox history")
	return ""
}

func TestQ03(t *testing.T) {
	for _, kind := range []string{"restart", "rename", "reset", "history"} {
		t.Run(kind, func(t *testing.T) {
			f := quota(t)
			d := asMap(decode(t, f.expect(t, "POST", keys, masterKey, `{"name":"one","domains":"example.com","addressQuota":1}`, 200))["key"])
			k := required(t, d, "value")
			p := keys + "/" + str(d["id"])
			f.issue(t, k, boxA, nil)
			switch kind {
			case "restart":
				f.restart(t)
			case "rename":
				f.expect(t, "PUT", p, masterKey, `{"name":"changed"}`, 200)
			case "reset":
				k = required(t, asMap(decode(t, f.expect(t, "PUT", p, masterKey, `{"reset":true}`, 200))["key"]), "value")
			case "history":
				f.expect(t, "DELETE", history+"/"+historyID(t, f, boxA), masterKey, "", 200, 204)
			}
			body := `{"localPart":"sam","domain":"example.com","subdomain":"x"}`
			f.expect(t, "POST", accounts, k, body, 429)
			f.token(t, boxC)
		})
	}
}

func TestQ04(t *testing.T) {
	for _, kind := range []string{"race", "addresses.write", "watch.write"} {
		t.Run(kind, func(t *testing.T) {
			f := quota(t)
			f.token(t, boxA)
			if kind == "race" {
				concurrent(t, func(i int) int {
					return f.call("POST", accounts, masterKey, addrBody([]string{boxB, "other@example.com"}[i])).Code
				}, 201, 429)
			} else {
				f.fault(t, kind)
				f.expect(t, "POST", accounts, masterKey, addrBody(boxB), 503)
				f.watched(t, 1)
				f.noRegistration(t, boxB)
				f.fault(t, "")
				f.token(t, boxC)
			}
			f.watched(t, 2)
		})
	}
}

func TestQ05(t *testing.T) {
	for _, kind := range []string{"expiry", "delete", "clear", "archive", "history"} {
		t.Run(kind, func(t *testing.T) {
			f := quota(t)
			now := f.clock(t)
			f.token(t, boxA)
			f.token(t, boxB)
			switch kind {
			case "expiry":
				*now = now.Add(2 * time.Hour)
			case "delete":
				f.expect(t, "DELETE", msgPath("/7", boxA), masterKey, "", 204)
			case "clear":
				f.expect(t, "DELETE", msgPath("", boxA), masterKey, "", 204)
			case "archive":
				f.expect(t, "PATCH", history+"/"+historyID(t, f, boxA), masterKey, `{"archived":true}`, 200)
			case "history":
				f.expect(t, "DELETE", history+"/"+historyID(t, f, boxA), masterKey, "", 200, 204)
			}
			f.watched(t, 2)
			f.expect(t, "POST", accounts, masterKey, addrBody(boxC), 429)
			f.expect(t, "DELETE", accounts+"/"+boxA, masterKey, "", 204)
			f.expect(t, "DELETE", accounts+"/"+boxA, masterKey, "", 204, 404)
			f.restart(t)
			f.watched(t, 1)
			f.token(t, boxC)
			f.expect(t, "POST", accounts, masterKey, addrBody(boxA), 429)
		})
	}
}

func TestQ06(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"empty", "", "root"}, {"sub", `{"localPart":"sam","subdomain":"x","domain":"example.com"}`, boxC}, {"wildcard", `{"domain":"example.com"}`, "wild"},
		{"legacy", addrBody(boxB), boxB}, {"conflict", `{"address":"sam@example.net","domain":"example.com"}`, ""},
		{"local", `{"localPart":"a+b"}`, ""}, {"label", `{"subdomain":"a..x"}`, ""}, {"none", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := quota(t)
			p := accounts
			if tc.name == "wildcard" {
				p += "/wildcard"
			}
			if tc.name == "none" {
				mustWriteJSON(t, f.domains, object{"domains": []string{"example.com"}, "enabled": []string{}})
			}
			if tc.want == "" {
				w := f.expect(t, "POST", p, masterKey, tc.body, 400)
				if tc.name == "none" {
					field(t, decode(t, w), "errorCode", "no_domains")
				}
				f.watched(t, 0)
				return
			}
			d := f.data(t, "POST", p, masterKey, tc.body, 201)
			a := required(t, d, "address")
			local, domain, _ := strings.Cut(a, "@")
			switch tc.want {
			case "root":
				if local == "" || (domain != "example.com" && domain != "example.net") {
					t.Error(a)
				}
			case "wild":
				if local == "" || !strings.HasSuffix(domain, ".example.com") || domain == ".example.com" {
					t.Error(a)
				}
			default:
				field(t, d, "address", tc.want)
			}
		})
	}
}

func TestQ07(t *testing.T) {
	f := quota(t)
	for _, op := range []string{"list", "mark"} {
		t.Run(op, func(t *testing.T) {
			f := quota(t)
			if op == "list" {
				f.expect(t, "GET", msgPath("", boxB), childKey, "", 200)
			} else {
				f.expect(t, "POST", "/v1/messages/mark-read", childKey, addrBody(boxB), 200)
			}
			f.watched(t, 0)
			f.noRegistration(t, boxB)
			f.token(t, boxA)
			f.token(t, boxC)
		})
	}
	d := f.data(t, "POST", accounts, childKey, "", 201)
	field(t, d, "domain", "example.net")
}

func unverify(t *testing.T, f *fixture) {
	t.Helper()
	if e := os.Remove(f.path(proofs)); e != nil && !os.IsNotExist(e) {
		t.Fatal(e)
	}
	f.restart(t)
}

func (f *fixture) txt(t *testing.T, fn func(string) ([]string, error)) {
	t.Helper()
	if r, ok := any(f.application).(interface {
		SetTXTLookupForTest(func(string) ([]string, error))
	}); ok {
		r.SetTXTLookupForTest(fn)
	}
}

func challenge(t *testing.T, f *fixture, p string) string {
	t.Helper()
	d := f.data(t, "POST", p+"/challenge", masterKey, "", 200)
	v := required(t, d, "value")
	if !strings.HasPrefix(v, "mailbucket-verification=") || len(v) < 46 {
		t.Error("missing random TXT challenge")
	}
	field(t, d, "name", "_mailbucket."+strings.TrimPrefix(p, "/api/domains/"))
	return v
}

func (f *fixture) public(t *testing.T) string {
	return f.expect(t, "GET", "/v1/domains", "", "", 200).Body.String()
}

func TestV01(t *testing.T) {
	for _, p := range []string{"public", "admin", accounts, watch, history, "/send", "sending"} {
		t.Run(p, func(t *testing.T) {
			f := withSending(t)
			unverify(t, f)
			calls := f.mockSend(nil)
			switch p {
			case "public":
				excludes(t, f.public(t), "example.com")
			case "admin":
				containsAll(t, f.expect(t, "GET", "/api/domains/status", masterKey, "", 200).Body.String(), "example.com", "pending")
			case "sending":
				f.expect(t, "PUT", domainAPI, masterKey, `{"sending":true}`, 400, 403)
			case "/send":
				f.expect(t, "POST", p, masterKey, sendBody, 403)
			default:
				f.expect(t, "POST", p, masterKey, addrBody(boxA), 400, 403)
			}
			if *calls != [3]int{} {
				t.Error("unverified send attempted")
			}
			f.watched(t, 0)
		})
	}
}

func TestV02(t *testing.T) {
	f := newFixture(t)
	unverify(t, f)
	v := challenge(t, f, domainAPI)
	var names []string
	f.txt(t, func(name string) ([]string, error) { names = append(names, name); return []string{v}, nil })
	f.expect(t, "POST", domainAPI+"/verify", masterKey, "", 200)
	if len(names) != 1 || names[0] != "_mailbucket.example.com" {
		t.Error(names)
	}
	f.restart(t)
	f.token(t, boxA)
	public := f.public(t)
	containsAll(t, public, `"isVerified":true`, `"isMxValid":true`, "example.com")
	excludes(t, public, v)
}

func TestV03(t *testing.T) {
	for _, kind := range []string{"empty", "wrong", "other", "old", "expired", "wildcard"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			unverify(t, f)
			now := f.clock(t)
			v := challenge(t, f, domainAPI)
			switch kind {
			case "wrong":
				v += "x"
			case "other":
				v = challenge(t, f, "/api/domains/example.net")
			case "old":
				if challenge(t, f, domainAPI) == v {
					t.Error("reused challenge")
				}
			case "expired":
				*now = now.Add(24 * time.Hour)
			case "empty", "wildcard":
				v = ""
			}
			f.txt(t, func(string) ([]string, error) { return []string{v}, nil })
			f.expect(t, "POST", domainAPI+"/verify", masterKey, "", 400)
			excludes(t, f.public(t), "example.com")
		})
	}
}

func TestV04(t *testing.T) {
	for _, kind := range []string{"pending", "verified"} {
		t.Run(kind, func(t *testing.T) {
			f := isolated(t)
			if kind == "pending" {
				unverify(t, f)
				challenge(t, f, domainAPI)
			}
			now := f.clock(t)
			f.txt(t, func(string) ([]string, error) { return nil, errors.New("temporary error") })
			f.expect(t, "POST", domainAPI+"/verify", masterKey, "", 503)
			if kind == "verified" {
				f.token(t, boxA)
				s := subscribe(t, f, 200)
				*now = now.Add(25 * time.Hour)
				f.expect(t, "POST", domainAPI+"/verify", masterKey, "", 503)
				_ = f.application.RunWebhookCycleForTest()
				s.check(t)
			}
			excludes(t, f.public(t), "example.com")
			f.expect(t, "POST", accounts, masterKey, addrBody(boxA), 400, 403)
		})
	}
}

func TestV05(t *testing.T) {
	for _, kind := range []string{"disabled", "root", "wild"} {
		t.Run(kind, func(t *testing.T) {
			f := withSending(t)
			calls := f.mockSend(nil)
			if kind == "disabled" {
				f.expect(t, "PUT", domainAPI, masterKey, `{"enabled":false}`, 200)
			} else {
				mustWriteJSON(t, f.health, object{"results": object{"example.com": object{"valid": false, "mx_ok": kind != "root", "wild_ok": kind != "wild"}}})
			}
			if kind == "wild" {
				f.token(t, boxA)
				f.expect(t, "POST", accounts+"/wildcard", masterKey, `{"domain":"example.com"}`, 400, 403)
			} else {
				f.expect(t, "POST", accounts, masterKey, `{"domain":"example.com"}`, 400, 403)
				f.expect(t, "POST", "/send", masterKey, sendBody, 403)
				if calls[2] != 0 {
					t.Error("delivered")
				}
			}
		})
	}
}

func TestV06(t *testing.T) {
	for _, why := range []string{"txt", "delete", "disable"} {
		t.Run(why, func(t *testing.T) {
			t.Setenv("MAILGO_SEND_ENABLED", "true")
			f := isolated(t)
			k := f.token(t, boxA)
			child := str(f.makeKey(t, "example.com")["value"])
			s := subscribe(t, f, 202)
			f.mockSend(nil)
			old := read(t, f.domains)
			switch why {
			case "txt":
				f.txt(t, func(string) ([]string, error) { return nil, nil })
				f.expect(t, "POST", domainAPI+"/verify", masterKey, "", 400)
			case "delete":
				f.expect(t, "DELETE", domainAPI, masterKey, "", 200)
			default:
				f.expect(t, "PUT", domainAPI, masterKey, `{"enabled":false}`, 200)
			}
			f.expect(t, "GET", msgPath("", boxA), child, "", 403)
			f.expect(t, "GET", me, k, "", 401)
			f.expect(t, "POST", accounts, masterKey, addrBody(boxA), 400, 403)
			f.expect(t, "POST", "/send", masterKey, sendBody, 403)
			cycle(t, f)
			s.check(t)
			mustWrite(t, f.domains, old, 0600)
			f.restart(t)
			f.expect(t, "GET", me, k, "", 401)
			if why == "delete" {
				excludes(t, f.public(t), "example.com")
			}
		})
	}
}

func TestV07(t *testing.T) {
	for _, kind := range []string{"child", "token", "unknown", "malformed"} {
		for _, op := range []string{"/challenge", "/verify", ""} {
			t.Run(kind+op, func(t *testing.T) {
				f := newFixture(t)
				k, p, want := masterKey, domainAPI, 403
				switch kind {
				case "child":
					k = childKey
				case "token":
					k = f.token(t, boxA)
				case "unknown":
					p = "/api/domains/unknown.test"
					want = 404
				case "malformed":
					p = "/api/domains/x..com"
					want = 400
				}
				f.txt(t, func(string) ([]string, error) { t.Error("unauthorized DNS"); return nil, nil })
				method := "POST"
				if op == "" {
					method = "PUT"
				}
				f.expect(t, method, p+op, k, `{"enabled":true}`, want)
			})
		}
	}
}

func TestV08(t *testing.T) {
	for _, a := range []string{boxA, boxC, boxB, "sam@badexample.com", "sam@off.example.com"} {
		t.Run(a, func(t *testing.T) {
			f := isolated(t)
			mustWriteJSON(t, f.domains, object{"domains": []string{"example.com", "off.example.com"}, "enabled": []string{"example.com"}, "min_level": 1, "max_level": 3})
			key := str(f.makeKey(t, "example.com")["value"])
			want := 403
			if a == boxA || a == boxC {
				want = 200
			} else {
				defer f.checkCalls(t)
			}
			f.expect(t, "GET", msgPath("", a), key, "", want)
		})
	}
}
