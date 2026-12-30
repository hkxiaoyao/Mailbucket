package app_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func (f *fixture) makeKey(t *testing.T, domains string) object {
	t.Helper()
	d := asMap(decode(t, f.expect(t, "POST", keys, masterKey, jsonBody(object{"name": "automation", "domains": domains}), 200))["key"])
	required(t, d, "id")
	required(t, d, "value")
	return d
}

func mode(t *testing.T, p string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != want {
		t.Errorf("%s mode %o, want %o", p, info.Mode().Perm(), want)
	}
}

func TestK01(t *testing.T) {
	f := newFixture(t)
	d := f.makeKey(t, "example.com")
	v := str(d["value"])
	if !strings.HasPrefix(v, "k_") || len(v) < 34 {
		t.Error("weak key shape")
	}
	disk := read(t, f.keys)
	mode(t, f.keys, 0600)
	excludes(t, disk, v, childKey, `"value"`)
	containsAll(t, strings.ToLower(disk), digest(v), "sha256")
}

func TestK02(t *testing.T) {
	for _, op := range []string{"list", "rename", "scope", "usage", "audit", "UI"} {
		t.Run(op, func(t *testing.T) {
			f := newFixture(t)
			d := f.makeKey(t, "example.com")
			v := str(d["value"])
			id := str(d["id"])
			var response string
			switch op {
			case "rename", "scope":
				body := map[string]string{"rename": `{"name":"new"}`, "scope": `{"domains":"example.net"}`}[op]
				response = f.expect(t, "PUT", keys+"/"+id, masterKey, body, 200).Body.String()
			case "audit":
				response = f.expect(t, "GET", events, masterKey, "", 200).Body.String()
			case "UI":
				excludes(t, read(t, "../../prod/new_index.html"), "esc(k.value)", "copyTextSafe(k.value)")
				return
			case "usage":
				f.expect(t, "GET", "/api/domains", v, "", 200)
			}
			list := f.expect(t, "GET", keys, masterKey, "", 200).Body.String()
			containsAll(t, list, id, "calls", "domains", "expires_at")
			excludes(t, response+list, v, digest(v), childKey, `"value"`, `"hash"`)
		})
	}
}

func TestK03(t *testing.T) {
	for _, kind := range []string{"header", "bearer", "digest", "usage", "wrong"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			d := f.makeKey(t, "example.com")
			v := str(d["value"])
			key := v
			bearer := ""
			want := 401
			switch kind {
			case "header":
				want = 200
			case "bearer":
				key = ""
				bearer = v
				want = 200
			case "digest":
				key = digest(v)
			case "usage":
				key = hash12(v)
			case "wrong":
				key += "x"
			}
			status(t, request(t, f.handler, "GET", "/auth", key, bearer, ""), want)
			rows := decode(t, f.expect(t, "GET", keys, masterKey, "", 200))["keys"].([]any)
			for _, row := range rows {
				if asMap(row)["id"] == d["id"] {
					field(t, asMap(row), "calls", map[bool]int{true: 1}[want == 200])
					return
				}
			}
			t.Fatal("missing usage ID")
		})
	}
}

func TestK04(t *testing.T) {
	f := newFixture(t)
	d := f.makeKey(t, "example.com")
	p := keys + "/" + str(d["id"])
	v := required(t, asMap(decode(t, f.expect(t, "PUT", p, masterKey, `{"reset":true}`, 200))["key"]), "value")
	excludes(t, f.expect(t, "GET", keys, masterKey, "", 200).Body.String(), v)
	f.expect(t, "GET", "/auth", str(d["value"]), "", 401)
	f.expect(t, "GET", "/auth", v, "", 200)
	f.expect(t, "DELETE", p, masterKey, "", 200)
	f.expect(t, "GET", "/auth", v, "", 401)
	f.restart(t)
	f.expect(t, "GET", "/auth", v, "", 401)
	f.expect(t, "PUT", p, masterKey, `{"reset":true}`, 404)
}

func TestK05(t *testing.T) {
	for _, a := range []string{boxA, boxB, boxC, "sam@badexample.com", "sam@disabled.test", "expired"} {
		t.Run(a, func(t *testing.T) {
			f := isolated(t)
			if a == "expired" {
				now := f.clock(t)
				setChildExpiry(t, f, *now)
				f.expect(t, "GET", "/auth", childKey, "", 401)
				return
			}
			scope := "example.com"
			if strings.HasSuffix(a, "disabled.test") {
				scope = ""
			}
			k := str(f.makeKey(t, scope)["value"])
			code := 403
			if a == boxA || a == boxC {
				code = 200
			} else {
				defer f.checkCalls(t)
			}
			f.expect(t, "GET", msgPath("", a), k, "", code)
		})
	}
}

func TestK06(t *testing.T) {
	for _, p := range managementPaths {
		t.Run(p, func(t *testing.T) {
			f := newFixture(t)
			m, path, _ := strings.Cut(p, " ")
			f.mockSend(nil)
			before := read(t, f.keys)
			f.expect(t, m, path, childKey, sendBody, 403)
			if read(t, f.keys) != before {
				t.Error("unauthorized change")
			}
		})
	}
	for _, body := range []string{`{"domains":12}`, `{"domains":["example.net","*."]}`, `{"expires_days":-1}`} {
		for _, m := range []string{"POST", "PUT"} {
			t.Run(m+body, func(t *testing.T) {
				f := newFixture(t)
				path := keys
				if m == "PUT" {
					path += "/child-id"
				}
				before := read(t, f.keys)
				w := f.call(m, path, masterKey, body)
				if read(t, f.keys) != before {
					t.Error("changed key on invalid input")
				}
				status(t, w, 400)
			})
		}
	}
}

func TestK07(t *testing.T) {
	for _, kind := range []string{"add", "reset", "failure"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			if kind == "failure" {
				f.fault(t, "keys.write")
				w := f.call("PUT", keys+"/child-id", masterKey, `{"reset":true}`)
				excludes(t, w.Body.String(), `"value"`)
				f.expect(t, "GET", "/auth", childKey, "", 200)
				status(t, w, 500, 503)
				return
			}
			var results [2]*httptest.ResponseRecorder
			concurrent(t, func(i int) int {
				if kind == "reset" && i == 1 {
					results[i] = f.call("PUT", keys+"/child-id", masterKey, `{"reset":true}`)
				} else {
					results[i] = f.call("POST", keys, masterKey, `{"name":"racer"}`)
				}
				return results[i].Code
			}, 200, 200)
			for _, w := range results {
				v := required(t, asMap(decode(t, w)["key"]), "value")
				f.expect(t, "GET", "/auth", v, "", 200)
				excludes(t, read(t, f.keys), v)
			}
		})
	}
}

type session struct {
	cookie *http.Cookie
	csrf   string
}

func sameOrigin(r *http.Request) { r.Header.Set("Origin", origin) }
func (s session) use(r *http.Request) {
	sameOrigin(r)
	r.AddCookie(s.cookie)
	r.Header.Set("X-CSRF-Token", s.csrf)
}

func (f *fixture) login(t *testing.T, key string, opts ...func(*http.Request)) session {
	t.Helper()
	w := f.call("POST", "/auth", "", jsonBody(object{"password": key}), append([]func(*http.Request){sameOrigin}, opts...)...)
	status(t, w, 200)
	excludes(t, w.Body.String()+w.Header().Get("Set-Cookie"), key)
	if !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		t.Error("cacheable auth response")
	}
	for _, c := range w.Result().Cookies() {
		if c.HttpOnly {
			if !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Domain != "" || c.Path != "/" || len(c.Value) < 22 {
				t.Error("unsafe session cookie")
			}
			csrf := w.Header().Get("X-CSRF-Token")
			if csrf == "" {
				csrf = required(t, decode(t, w), "csrfToken")
			}
			return session{c, csrf}
		}
	}
	t.Fatal("no HttpOnly session cookie")
	return session{}
}

func TestC02(t *testing.T) {
	f := newFixture(t)
	a := f.login(t, masterKey)
	b := f.login(t, masterKey)
	if a.cookie.Value == b.cookie.Value {
		t.Error("reused session")
	}
}

func TestC03(t *testing.T) {
	console(t, "C03", "password")
	f := isolated(t)
	s := f.login(t, masterKey)
	for _, p := range []string{"/auth", keys, msgPath("", boxA), history, source(boxA, "7")} {
		w := f.call("GET", p, "", "", s.use)
		status(t, w, 200)
		excludes(t, w.Body.String(), masterKey)
	}
	excludes(t, read(t, "../../prod/new_index.html"), "X-API-Key': getKey()", "setKey(p)", "?key=' +")
}

func TestC04(t *testing.T) {
	for _, why := range []string{"expiry", "reset", "delete"} {
		t.Run(why, func(t *testing.T) {
			f := isolated(t)
			now := f.clock(t)
			setChildExpiry(t, f, now.Add(time.Hour))
			s := f.login(t, childKey)
			status(t, f.call("GET", msgPath("", boxB), "", "", s.use), 200)
			status(t, f.call("GET", keys, "", "", s.use), 403)
			switch why {
			case "expiry":
				*now = now.Add(time.Hour)
			case "reset":
				f.expect(t, "PUT", keys+"/child-id", masterKey, `{"reset":true}`, 200)
			case "delete":
				f.expect(t, "DELETE", keys+"/child-id", masterKey, "", 200)
			}
			status(t, f.call("GET", "/auth", "", "", s.use), 401)
		})
	}
}

func TestC05(t *testing.T) {
	console(t, "C05", "expired-ui")
	for _, kind := range []string{"wrong", "missing", "forged", "expired", "OPTIONS"} {
		t.Run(kind, func(t *testing.T) {
			f := isolated(t)
			now := f.clock(t)
			var w *httptest.ResponseRecorder
			want := 401
			switch kind {
			case "wrong":
				w = f.call("POST", "/auth", "", `{"password":"bad"}`, sameOrigin)
			case "missing":
				w = f.call("GET", keys, "", "")
			case "OPTIONS":
				w = f.call("OPTIONS", "/auth", "", "")
				want = 200
			default:
				s := f.login(t, masterKey)
				if kind == "forged" {
					s.cookie.Value += "x"
				} else {
					*now = now.Add(8 * time.Hour)
				}
				w = f.call("GET", keys, "", "", s.use)
			}
			status(t, w, want)
			for _, c := range w.Result().Cookies() {
				if c.Value != "" {
					t.Error("invalid session received cookie")
				}
			}
		})
	}
}

func TestC06(t *testing.T) {
	for _, kind := range []string{"logout", "rotation"} {
		t.Run(kind, func(t *testing.T) {
			f := isolated(t)
			prior := f.login(t, masterKey)
			s := f.login(t, masterKey, prior.use)
			if s.cookie.Value == prior.cookie.Value {
				t.Error("session fixation")
			}
			if kind == "logout" {
				w := f.call("POST", "/logout", "", "", s.use)
				status(t, w, 200, 204)
				if !strings.Contains(w.Header().Get("Set-Cookie"), s.cookie.Name+"=;") {
					t.Error("cookie not cleared")
				}
			} else {
				mustWrite(t, f.env, "API_KEY=rotated\n", 0600)
			}
			for _, old := range []session{s, prior} {
				status(t, f.call("GET", keys, "", "", old.use), 401)
			}
		})
	}
}

func TestC07(t *testing.T) {
	cross := func(r *http.Request) {
		r.Header.Set("Origin", "https://other.example.org")
		r.Header.Set("Sec-Fetch-Site", "cross-site")
	}
	t.Run("login", func(t *testing.T) {
		w := newFixture(t).call("POST", "/auth", "", jsonBody(object{"password": masterKey}), cross)
		status(t, w, 403)
	})
	for _, kind := range []string{"cross", "missing", "wrong", "valid"} {
		for _, next := range []bool{true, false} {
			t.Run(kind+textID(next), func(t *testing.T) {
				f := isolated(t)
				s := f.login(t, masterKey)
				method, path := "POST", accounts
				if next {
					method, path = "GET", msgPath("/next", boxA)
				}
				w := f.call(method, path, "", "", s.use, func(r *http.Request) {
					switch kind {
					case "cross":
						cross(r)
					case "missing":
						r.Header.Del("X-CSRF-Token")
					case "wrong":
						r.Header.Set("X-CSRF-Token", "bad")
					}
				})
				if kind == "valid" {
					status(t, w, map[bool]int{true: 200, false: 201}[next])
				} else {
					f.checkCalls(t)
					f.watched(t, 0)
					status(t, w, 403)
				}
			})
		}
	}
}

func TestC08(t *testing.T) {
	for _, kind := range []string{"invalid", "child", "conflict", "query"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			switch kind {
			case "query":
				f.expect(t, "GET", keys+"?key="+masterKey, "", "", 401)
			case "conflict":
				status(t, request(t, f.handler, "GET", keys, masterKey, childKey, ""), 400)
			default:
				s := f.login(t, masterKey)
				k, want := "wrong", 401
				if kind == "child" {
					k = childKey
					want = 403
				}
				status(t, f.call("GET", keys, k, "", s.use), want)
			}
		})
	}
}
