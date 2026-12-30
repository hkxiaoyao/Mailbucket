package app_test

import (
	"bytes"
	"errors"
	"log"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

const auditFile = "audit_events.jsonl"

func audit(t *testing.T, f *fixture, action, result string) object {
	t.Helper()
	f.restart(t)
	d := f.data(t, "GET", events+"?action="+action+"&result="+result, masterKey, "", 200)
	rows, _ := d["items"].([]any)
	if len(rows) == 0 {
		t.Fatalf("no persisted %s %s event", action, result)
	}
	for _, v := range rows {
		row := asMap(v)
		field(t, row, "action", action)
		field(t, row, "result", result)
		for _, key := range []string{"id", "actorType", "actorId", "source", "target", "reason"} {
			required(t, row, key)
		}
		stamp, err := time.Parse(time.RFC3339, required(t, row, "timestamp"))
		if err != nil || stamp.Location() != time.UTC {
			t.Error("audit timestamp must be UTC")
		}
	}
	return asMap(rows[0])
}

func TestA01(t *testing.T) {
	for _, op := range []string{"login", "bad-login", "logout", "key.create", "key.reset", "key.delete", "token.issue", "token.refresh", "token.revoke", "domain.verify", "domain.toggle"} {
		t.Run(op, func(t *testing.T) {
			f := isolated(t)
			result := "success"
			switch op {
			case "login":
				f.login(t, masterKey)
			case "bad-login":
				status(t, f.call("POST", "/auth", "", `{"password":"wrong"}`, sameOrigin), 401)
				op = "login"
				result = "failure"
			case "logout":
				s := f.login(t, masterKey)
				status(t, f.call("POST", "/logout", "", "", s.use), 204, 200)
			case "key.create":
				f.makeKey(t, "example.com")
			case "key.reset":
				f.expect(t, "PUT", keys+"/child-id", masterKey, `{"reset":true}`, 200)
			case "key.delete":
				f.expect(t, "DELETE", keys+"/child-id", masterKey, "", 200)
			case "token.issue":
				f.token(t, boxA)
			case "token.refresh":
				f.expect(t, "POST", refresh, f.token(t, boxA), "", 200)
			case "token.revoke":
				f.expect(t, "POST", revoke, f.token(t, boxA), "", 204)
			case "domain.verify":
				v := challenge(t, f, domainAPI)
				f.txt(t, func(string) ([]string, error) { return []string{v}, nil })
				f.expect(t, "POST", domainAPI+"/verify", masterKey, "", 200)
			case "domain.toggle":
				f.expect(t, "PUT", domainAPI, masterKey, `{"enabled":false}`, 200)
			}
			row := audit(t, f, op, result)
			excludes(t, jsonBody(row), masterKey, childKey, boxA)
		})
	}
}

func TestA02(t *testing.T) {
	for _, op := range []string{"source.read", "message.delete", "account.delete", "history.export", "history.cleanup", "rate.reject", "quota.reject", "send", "webhook.update", "webhook.delivery", "migrate", "restore"} {
		for _, result := range []string{"success", "failure"} {
			if strings.HasSuffix(op, "reject") && result == "success" {
				continue
			}
			t.Run(op+"/"+result, func(t *testing.T) {
				fail := result == "failure"
				if op == "migrate" || op == "restore" {
					m := legacy(t)
					if op == "restore" {
						m.run(t, "migrate")
					}
					if fail {
						if op == "restore" {
							mustWrite(t, m.backup+"/manifest.json", "{", 0600)
						} else {
							mustWrite(t, m.file("keys.json"), "{", 0600)
						}
						if err := m.command(t, op).Run(); err == nil {
							t.Error("expected failure")
						}
					} else {
						m.run(t, op)
					}
					containsAll(t, read(t, m.file(auditFile)), op, result)
					return
				}
				t.Setenv("MAILGO_SEND_ENABLED", "true")
				t.Setenv("MAILGO_ADDRESS_QUOTA", "1")
				t.Setenv("MAILGO_RATE_READ", "2")
				f := compatibleMailbox(t)
				k := masterKey
				if fail {
					k = childKey
				}
				var id string
				switch op {
				case "rate.reject":
					exhaust(t, f, masterKey)
					limited(t, f.call("GET", msgPath("", boxA), masterKey, ""))
				case "quota.reject":
					f.token(t, boxA)
					f.expect(t, "POST", accounts, masterKey, addrBody(boxB), 429)
				case "send":
					var e error
					if fail {
						e = errors.New("delivery failed")
					}
					f.mockSend(e)
					f.expect(t, "POST", "/send", masterKey, sendBody, map[bool]int{true: 502, false: 200}[fail])
				case "webhook.delivery":
					s := subscribe(t, f, 200)
					f.token(t, boxA)
					if fail {
						s.respond(500)
					}
					_ = f.application.RunWebhookCycleForTest()
					s.check(t, boxA+"/7")
					id = s.received[0].Header.Get("X-YYDS-Delivery")
				default:
					m, p, body := "GET", source(boxA, "7"), ""
					switch op {
					case "message.delete":
						m, p = "DELETE", msgPath("/7", boxA)
					case "account.delete":
						f.token(t, boxA)
						m, p = "DELETE", accounts+"/"+boxA
					case "history.export":
						p = "/api/history/export?kind=messages&format=json"
					case "history.cleanup":
						m, p, body = "POST", "/api/history/cleanup", `{"scope":"test"}`
					case "webhook.update":
						s := subscribe(t, f, 200)
						m, p, body = "PATCH", hooks+"/"+s.id, `{"isActive":false}`
					}
					w := f.call(m, p, k, body)
					if fail {
						status(t, w, 403)
					} else {
						status(t, w, 200, 204)
					}
				}
				row := audit(t, f, op, result)
				if id != "" {
					field(t, row, "deliveryId", id)
				}
			})
		}
	}
}

func TestA03(t *testing.T) {
	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(old)
	f := compatibleMailbox(t)
	s := subscribe(t, f, 500)
	k := f.token(t, boxA)
	_, sig := tokenParts(t, k)
	markers := []string{masterKey, childKey, digest(childKey), s.secret, k, sig, "cookie-marker", "challenge-marker", "url-marker", "body-marker", "subject-marker", "111111", "file-marker", "error-marker", "forged-event"}
	challengeResponse := f.call("POST", domainAPI+"/challenge", masterKey, "")
	if challengeResponse.Code == 200 {
		markers = append(markers, required(t, asMap(decode(t, challengeResponse)["data"]), "value"))
	}
	m := f.mailboxes[boxA][0]
	m["body"] = object{"text": "body-marker\r\nforged-event"}
	m["subject"] = "subject-marker verification code 111111"
	m["attachments"] = []object{{"filename": "file-marker"}}
	f.call("POST", "/auth", "", `{"password":"error-marker\r\nforged-event"}`, sameOrigin, func(r *http.Request) { r.Header.Set("Cookie", "session=cookie-marker") })
	f.expect(t, "PATCH", hooks+"/"+s.id, masterKey, jsonBody(object{"url": s.url + "?v=url-marker"}), 200)
	_ = f.application.RunWebhookCycleForTest()
	if len(s.received) > 0 {
		markers = append(markers, s.received[0].Header.Get("X-YYDS-Signature"))
	}
	excludes(t, logs.String()+read(t, f.deliveries), markers...)
	p := f.path(auditFile)
	if _, err := os.Stat(p); err != nil {
		t.Fatal("missing persistent security events")
	}
	excludes(t, read(t, p), markers...)
}

func TestA04(t *testing.T) {
	for _, role := range []string{"admin", "child", "temporary", "anonymous", "file"} {
		t.Run(role, func(t *testing.T) {
			f := newFixture(t)
			k, want := masterKey, 200
			switch role {
			case "child":
				k, want = childKey, 403
			case "temporary":
				k, want = f.token(t, boxA), 403
			case "anonymous":
				k, want = "", 401
			case "file":
				f.makeKey(t, "example.com")
				mode(t, f.path(auditFile), 0600)
				f.expect(t, "GET", "/data/"+auditFile, masterKey, "", 404)
				return
			}
			f.expect(t, "GET", events, k, "", want)
		})
	}
}

func TestA05(t *testing.T) {
	for _, kind := range []string{"key", "send", "webhook", "result"} {
		t.Run(kind, func(t *testing.T) {
			t.Setenv("MAILGO_SEND_ENABLED", "true")
			f := compatibleMailbox(t)
			count := f.mockSend(nil)
			s := subscribe(t, f, 200)
			f.token(t, boxA)
			point := "audit.intent"
			if kind == "result" {
				point = "audit.result"
			}
			f.fault(t, point)
			switch kind {
			case "key":
				before := read(t, f.keys)
				w := f.call("POST", keys, masterKey, `{"name":"blocked"}`)
				if read(t, f.keys) != before {
					t.Error("mutation without intent")
				}
				status(t, w, 503)
			case "send":
				w := f.call("POST", "/send", masterKey, sendBody)
				if *count != [3]int{} {
					t.Error("sent without audit intent")
				}
				status(t, w, 503)
			case "webhook":
				if f.application.RunWebhookCycleForTest() == nil {
					t.Error("missing audit error")
				}
				s.check(t)
			case "result":
				_ = f.application.RunWebhookCycleForTest()
				f.fault(t, "")
				retry(t, f)
				s.check(t, boxA+"/7")
			}
		})
	}
}
