package app_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

var allScopes = []string{"read", "seen", "delete_message", "delete_account", "watch"}

func TestT01(t *testing.T) {
	f := isolated(t)
	now := f.clock(t)
	x, y := f.issue(t, masterKey, boxA, nil), f.issue(t, masterKey, boxA, nil)
	for _, k := range []string{"token", "jti"} {
		if x[k] == y[k] {
			t.Errorf("reused %s", k)
		}
	}
	for _, d := range []object{x, y} {
		id := required(t, d, "jti")
		b, e := hex.DecodeString(id)
		if e != nil {
			b, e = base64.RawURLEncoding.DecodeString(id)
		}
		if e != nil || len(b) < 16 {
			t.Error("jti shorter than 128 bits")
		}
		expiry, e := time.Parse(time.RFC3339, required(t, d, "expiresAt"))
		if e != nil || !expiry.Equal(now.Add(time.Hour)) || expiry.Location() != time.UTC {
			t.Error("wrong default expiry")
		}
		field(t, f.data(t, "GET", me, str(d["token"]), "", 200), "expiresAt", d["expiresAt"])
	}
}

// Wire convention used for the independent verifier: tmp_<base64url JSON>.<hex HMAC of JSON>.
func sign(raw []byte) string {
	mac := hmac.New(sha256.New, []byte(masterKey))
	mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil))
}

func tokenParts(t *testing.T, token string) ([]byte, string) {
	t.Helper()
	body, sig, ok := strings.Cut(strings.TrimPrefix(token, "tmp_"), ".")
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if !ok || err != nil {
		t.Fatal("invalid token encoding")
	}
	return raw, sig
}

func TestT02(t *testing.T) {
	f := isolated(t)
	d := f.issue(t, masterKey, boxA, nil)
	raw, sig := tokenParts(t, str(d["token"]))
	if sig != sign(raw) {
		t.Errorf("signature has %d hex chars, expected full 32-byte HMAC-SHA256 over claims", len(sig))
	}
	var c object
	if json.Unmarshal(raw, &c) != nil {
		t.Fatal("missing signed claims")
	}
	for _, key := range []string{"v", "iat", "exp", "issuer", "issuerVersion", "address", "jti", "scopes"} {
		if c[key] == nil {
			t.Errorf("unsigned %s", key)
		}
	}
	for _, key := range []string{"address", "jti", "scopes"} {
		field(t, c, key, d[key])
	}
	field(t, c, "scopes", []string{"read"})
	expiry, err := time.Parse(time.RFC3339, required(t, d, "expiresAt"))
	if err != nil {
		t.Fatal(err)
	}
	field(t, c, "exp", expiry.Unix())
}

func changeClaim(t *testing.T, token, key string, value any, resign bool) string {
	t.Helper()
	raw, sig := tokenParts(t, token)
	var c object
	if json.Unmarshal(raw, &c) != nil {
		t.Fatalf("cannot vary %s: token only signs a bare address", key)
	}
	if c[key] == nil {
		t.Fatalf("missing signed field %s", key)
	}
	if value == nil {
		delete(c, key)
	} else {
		c[key] = value
	}
	raw = []byte(jsonBody(c))
	if resign {
		sig = sign(raw)
	}
	return "tmp_" + base64.RawURLEncoding.EncodeToString(raw) + "." + sig
}

func TestT03(t *testing.T) {
	for name, value := range (object{"address": boxB, "jti": "changed", "scopes": []string{"delete_account"}, "v": 2, "iat": 1, "exp": 2, "issuer": "other", "issuerVersion": 999, "legacy": nil, "signature": nil, "short": nil, "extra": nil, "encoding": nil, "missing": nil, "version": nil, "unknown": nil}) {
		t.Run(name, func(t *testing.T) {
			f := isolated(t)
			token := f.token(t, boxA)
			switch name {
			case "legacy":
				token = "tmp_" + base64.RawURLEncoding.EncodeToString([]byte(boxA)) + "." + sign([]byte(boxA))[:16]
			case "signature":
				i := strings.IndexByte(token, '.') + 1
				token = token[:i] + map[bool]string{true: "1", false: "0"}[token[i] == '0'] + token[i+1:]
			case "short":
				token = token[:len(token)-1]
			case "extra":
				token += ".extra"
			case "encoding":
				token = "tmp_!." + sign(nil)
			case "missing":
				token = changeClaim(t, token, "exp", nil, true)
			case "version":
				token = changeClaim(t, token, "v", 99, true)
			case "unknown":
				token = changeClaim(t, token, "scopes", []string{"admin"}, true)
			default:
				token = changeClaim(t, token, name, value, false)
			}
			defer f.checkCalls(t)
			w := f.expect(t, "GET", me, token, "", 401)
			if len(w.Result().Cookies()) != 0 {
				t.Error("issued cookie")
			}
		})
	}
}

func TestT04(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delta int
		want  int
	}{{"before", 59, 200}, {"at", 60, 401}, {"after", 61, 401}, {"future", -1, 401}, {"inverted", 0, 401}} {
		t.Run(tc.name, func(t *testing.T) {
			f := isolated(t)
			now := f.clock(t)
			tok := str(f.issue(t, masterKey, boxA, object{"ttlSeconds": 60})["token"])
			if tc.name == "inverted" {
				tok = changeClaim(t, tok, "exp", now.Unix()-1, true)
			}
			*now = now.Add(time.Duration(tc.delta) * time.Second)
			if tc.want == 401 {
				defer f.checkCalls(t)
			}
			f.expect(t, "GET", me, tok, "", tc.want)
		})
	}
}

func TestT05(t *testing.T) {
	for _, body := range []string{`{"localPart":"sam","ttlSeconds":0}`, `{"localPart":"sam","ttlSeconds":-1}`, `{"localPart":"sam","ttlSeconds":86401}`, `{"localPart":"sam","scopes":["root"]}`} {
		t.Run(body, func(t *testing.T) {
			f := isolated(t)
			w := f.call("POST", accounts, masterKey, body)
			f.watched(t, 0)
			f.noRegistration(t, boxA)
			status(t, w, 400)
		})
	}
	t.Run("parent", func(t *testing.T) {
		f := isolated(t)
		now := f.clock(t)
		end := now.Add(10 * time.Minute)
		setChildExpiry(t, f, end)
		d := f.issue(t, childKey, boxB, object{"ttlSeconds": 3600})
		field(t, d, "expiresAt", end.Format(time.RFC3339))
	})
}

type operation struct {
	method, path, body, scope string
	code                      int
}

func mailOps(a string) []operation {
	ops := []operation{{"GET", msgPath("", a), "", "read", 200}, {"GET", msgPath("/7", a), "", "read", 200}, {"GET", source(a, "7"), "", "read", 200},
		{"GET", msgPath("/next", a), "", "seen", 200}, {"PATCH", msgPath("/7", a), "", "seen", 200}, {"POST", "/v1/messages/mark-read", addrBody(a), "seen", 200},
		{"DELETE", msgPath("/7", a), "", "delete_message", 204}, {"POST", watch, addrBody(a), "watch", 200}}
	for _, id := range []string{a, hexAddress(a)} {
		for _, p := range []string{accounts + "/" + id, "/v1/inboxes/" + id, "/v1/inboxes/" + id + "/messages"} {
			ops = append(ops, operation{"GET", p, "", "read", 200})
		}
		ops = append(ops, operation{"DELETE", accounts + "/" + id, "", "delete_account", 204})
	}
	return ops
}

func testScope(t *testing.T, scope string) {
	ops := append(mailOps(boxA), operation{"GET", me, "", "read", 200})
	for _, op := range ops {
		t.Run(op.method+op.path, func(t *testing.T) {
			f := compatibleMailbox(t)
			var k string
			if scope == "read" {
				k = f.token(t, boxA)
			} else {
				k = f.token(t, boxA, "read", scope)
			}
			want := op.code
			if op.scope != "read" && op.scope != scope {
				want = 403
				defer f.checkCalls(t)
			}
			f.expect(t, op.method, op.path, k, op.body, want)
		})
	}
}

func TestT06(t *testing.T) { testScope(t, "read") }
func TestT07(t *testing.T) {
	for _, scope := range allScopes[1:] {
		t.Run(scope, func(t *testing.T) { testScope(t, scope) })
	}
}

func TestT08(t *testing.T) {
	for _, a := range []string{boxB, boxC, "other@example.com"} {
		for _, op := range mailOps(a) {
			t.Run(a+"/"+op.method+op.path, func(t *testing.T) {
				f := isolated(t)
				k := f.token(t, boxA, allScopes...)
				defer f.checkCalls(t)
				f.expect(t, op.method, op.path, k, op.body, 403)
				f.watched(t, 1)
			})
		}
	}
}

var managementPaths = []string{"GET /api/keys", "POST /api/keys", "GET /api/domains/status", "GET /api/audit/overview", "GET /api/history/mailboxes", "GET /api/wh", "POST /api/wh/id/test", "GET " + hooks, "GET " + hooks + "/id/deliveries", "POST " + hooks + "/id/test", "POST /send"}

func TestT09(t *testing.T) {
	for _, p := range append([]string{"POST " + accounts, "POST " + accounts + "/wildcard", "POST /auth"}, managementPaths...) {
		t.Run(p, func(t *testing.T) {
			f := isolated(t)
			k := f.token(t, boxA)
			m, path, _ := strings.Cut(p, " ")
			calls := f.mockSend(nil)
			w := f.call(m, path, k, sendBody)
			f.checkCalls(t)
			f.watched(t, 1)
			if *calls != [3]int{} || w.Header().Get("Set-Cookie") != "" {
				t.Error("unauthorized side effects")
			}
			status(t, w, 403)
		})
	}
}

func TestT10(t *testing.T) {
	for _, body := range []string{"", addrBody(boxA), "race"} {
		t.Run("refresh-"+body, func(t *testing.T) {
			f := isolated(t)
			old := f.issue(t, masterKey, boxA, object{"scopes": []string{"read", "seen"}})
			k := str(old["token"])
			if body == "race" {
				concurrent(t, func(int) int { return f.call("POST", refresh, k, "").Code }, 200, 401)
			} else {
				d := f.data(t, "POST", refresh, k, body, 200)
				for _, key := range []string{"token", "jti"} {
					if d[key] == old[key] || str(d[key]) == "" {
						t.Errorf("did not rotate %s", key)
					}
				}
				for _, key := range []string{"address", "scopes", "expiresAt"} {
					field(t, d, key, old[key])
				}
				f.expect(t, "GET", me, str(d["token"]), "", 200)
			}
			f.expect(t, "GET", me, k, "", 401)
		})
	}
}

func TestT11(t *testing.T) {
	for _, body := range []string{addrBody(boxB), `{"scopes":["delete_account"]}`, `{"ttlSeconds":7200}`, "expired", "revoked", "master", "child"} {
		t.Run(body, func(t *testing.T) {
			f := isolated(t)
			now := f.clock(t)
			k := f.token(t, boxA)
			want := 401
			payload := ""
			switch body {
			case "expired":
				*now = now.Add(time.Hour)
			case "revoked":
				f.expect(t, "POST", revoke, k, "", 204)
			case "master":
				k = masterKey
			case "child":
				k = childKey
			default:
				want = 403
				payload = body
			}
			w := f.expect(t, "POST", refresh, k, payload, want)
			excludes(t, w.Body.String(), "tmp_")
			if want == 403 {
				f.expect(t, "GET", me, k, "", 200)
			}
		})
	}
}

func TestT12(t *testing.T) {
	for _, mode := range []string{"self", "admin", "other", "missing"} {
		t.Run(mode, func(t *testing.T) {
			f := isolated(t)
			a := f.issue(t, masterKey, boxA, nil)
			b := f.token(t, boxA)
			k := str(a["token"])
			body := jsonBody(object{"jti": a["jti"]})
			switch mode {
			case "self":
				f.expect(t, "POST", revoke, k, "", 204)
			case "admin":
				f.expect(t, "POST", revoke, masterKey, body, 204)
			case "other":
				f.expect(t, "POST", revoke, b, body, 403)
				f.expect(t, "GET", me, k, "", 200)
				return
			case "missing":
				f.expect(t, "POST", revoke, masterKey, `{"jti":"0123456789abcdef0123456789abcdef"}`, 404)
				return
			}
			f.restart(t)
			f.expect(t, "GET", me, k, "", 401)
			f.expect(t, "POST", refresh, k, "", 401)
			f.expect(t, "GET", me, b, "", 200)
		})
	}
}

func TestT13(t *testing.T) {
	for _, why := range []string{"delete", "reset", "narrow", "rotate", "recreate", "poll"} {
		t.Run(why, func(t *testing.T) {
			f := isolated(t)
			parent := childKey
			if why == "rotate" || why == "recreate" {
				parent = masterKey
			}
			k := str(f.issue(t, parent, boxB, object{"scopes": []string{"read", "seen"}})["token"])
			p := keys + "/child-id"
			switch why {
			case "delete":
				f.expect(t, "DELETE", p, masterKey, "", 200)
			case "reset":
				f.expect(t, "PUT", p, masterKey, `{"reset":true}`, 200)
			case "narrow":
				f.expect(t, "PUT", p, masterKey, `{"domains":"example.com"}`, 200)
			case "rotate":
				mustWrite(t, f.env, "API_KEY=rotated-test-secret\n", 0600)
			case "recreate":
				f.expect(t, "DELETE", accounts+"/"+boxB, masterKey, "", 204)
				f.token(t, boxB)
			case "poll":
				old := http.DefaultTransport
				defer func() { http.DefaultTransport = old }()
				http.DefaultTransport = roundTrip(func(r *http.Request) (*http.Response, error) {
					resp, e := old.RoundTrip(r)
					f.call("DELETE", p, masterKey, "")
					return resp, e
				})
				w := f.call("GET", msgPath("/next", boxB)+"&wait=1", k, "")
				http.DefaultTransport = old
				status(t, w, 401)
				checkList(t, f, msgPath("", boxB), 2, 2, "8", "7")
			}
			f.expect(t, "GET", me, k, "", 401)
			f.restart(t)
			f.expect(t, "GET", me, k, "", 401)
		})
	}
}

func TestT14(t *testing.T) {
	for _, point := range []string{"missing", "empty", "random", "revocation.read", "revocation.write"} {
		t.Run(point, func(t *testing.T) {
			f := isolated(t)
			if point == "missing" || point == "empty" {
				if point == "missing" {
					if e := os.Remove(f.env); e != nil {
						t.Fatal(e)
					}
				} else {
					mustWrite(t, f.env, "API_KEY=\n", 0600)
				}
				rejectStartup(t, f, "")
				return
			}
			k := f.token(t, boxA)
			f.fault(t, point)
			var w string
			switch point {
			case "random":
				w = f.expect(t, "POST", accounts, masterKey, addrBody(boxB), 503).Body.String()
				f.noRegistration(t, boxB)
			case "revocation.read":
				w = f.expect(t, "GET", me, k, "", 503).Body.String()
			case "revocation.write":
				w = f.expect(t, "POST", revoke, k, "", 503).Body.String()
			}
			excludes(t, w, "tmp_")
		})
	}
}

func TestT15(t *testing.T) {
	for _, k := range []string{masterKey, childKey} {
		t.Run(map[bool]string{true: "master", false: "child"}[k == masterKey], func(t *testing.T) {
			f := isolated(t)
			defer f.checkCalls(t)
			field(t, decode(t, f.expect(t, "GET", me, k, "", 400)), "errorCode", "no_temp_inbox")
		})
	}
}
