package app_test

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

const publicIP = "93.184.216.34"

type webhookNetwork interface {
	SetWebhookNetworkForTest(func(string) ([]net.IP, error), func(context.Context, string, string) (net.Conn, error), *x509.CertPool)
}

type networkProbe struct {
	*fixture
	mu      sync.Mutex
	dials   []string
	queries int
	lookup  func(int) ([]net.IP, error)
}

func network(t *testing.T, tls bool, handler http.HandlerFunc) *networkProbe {
	t.Helper()
	f := compatibleMailbox(t)
	f.cfg.AllowPrivateWebhooks = false
	f.restart(t)
	p := &networkProbe{fixture: f, lookup: func(int) ([]net.IP, error) { return []net.IP{net.ParseIP(publicIP)}, nil }}
	srv := httptest.NewUnstartedServer(handler)
	roots := x509.NewCertPool()
	if tls {
		srv.StartTLS()
		roots.AddCert(srv.Certificate())
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	resolve := func(host string) ([]net.IP, error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.queries++
		return p.lookup(p.queries)
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		p.mu.Lock()
		p.dials = append(p.dials, addr)
		p.mu.Unlock()
		host, _, _ := net.SplitHostPort(addr)
		if host != publicIP {
			return nil, errors.New("unverified destination")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	if n, ok := any(f.application).(webhookNetwork); ok {
		n.SetWebhookNetworkForTest(resolve, dial, roots)
	}
	// Fail closed when the legacy client tries to use ambient DNS or a proxy.
	oldDNS, oldHTTP := net.DefaultResolver, http.DefaultTransport
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: p.dnsPipe}
	http.DefaultTransport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.String(), f.inbucket.URL+"/") {
			return oldHTTP.RoundTrip(r)
		}
		p.mu.Lock()
		p.dials = append(p.dials, "unvalidated "+r.URL.Host)
		p.mu.Unlock()
		return nil, errors.New("ambient transport forbidden")
	})
	t.Cleanup(func() { net.DefaultResolver = oldDNS; http.DefaultTransport = oldHTTP })
	return p
}

func (p *networkProbe) target(t *testing.T, url string) {
	mustWriteJSON(t, p.webhooks, object{"webhooks": []object{{"id": "test", "url": url, "enabled": true, "secret": "test-signing-marker"}}})
}

func (p *networkProbe) deliver(t *testing.T, api string, want bool) {
	t.Helper()
	d := decode(t, p.expect(t, "POST", api+"/test/test", masterKey, "", 200))
	if api == hooks {
		field(t, asMap(d["data"]), "success", want)
	} else {
		field(t, d, "ok", want)
	}
}

func (p *networkProbe) check(t *testing.T, want ...string) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if !slices.Equal(p.dials, want) {
		t.Errorf("dialled %v want %v (DNS checks %d)", p.dials, want, p.queries)
	}
}

func TestN01(t *testing.T) {
	for _, scheme := range []string{"https", "http"} {
		for _, api := range []string{hooks, "/api/wh"} {
			t.Run(scheme+api, func(t *testing.T) {
				p := network(t, scheme == "https", func(w http.ResponseWriter, r *http.Request) {
					if r.Host != "example.com:8443" || scheme == "https" && (r.TLS == nil || r.TLS.ServerName != "example.com") {
						t.Error("lost Host or SNI")
					}
					w.WriteHeader(202)
				})
				p.target(t, scheme+"://example.com:8443/cb")
				p.deliver(t, api, true)
				p.check(t, publicIP+":8443")
			})
		}
	}
}

func blocked(t *testing.T, url string, addresses []string) {
	for _, api := range []string{hooks, "/api/wh", "patch", "legacy"} {
		t.Run(api, func(t *testing.T) {
			p := network(t, false, func(http.ResponseWriter, *http.Request) { t.Error("unsafe delivery") })
			p.lookup = func(int) ([]net.IP, error) {
				var ips []net.IP
				for _, a := range addresses {
					ips = append(ips, net.ParseIP(a))
				}
				return ips, nil
			}
			defer p.check(t)
			if api == "legacy" {
				p.target(t, url)
				p.deliver(t, hooks, false)
				return
			}
			method := "POST"
			if api == "patch" {
				p.target(t, "https://example.com")
				api = hooks + "/test"
				method = "PATCH"
			}
			before := read(t, p.webhooks)
			w := p.call(method, api, masterKey, jsonBody(object{"url": url, "allowPrivateWebhooks": true}))
			if read(t, p.webhooks) != before {
				t.Error("saved unsafe URL")
			}
			status(t, w, 400)
		})
	}
}

func TestN02(t *testing.T) {
	for _, raw := range []string{"https:///empty", "https://user:secret@example.com", "https://example.com:65536", "https://example.com:0", "ftp://example.com"} {
		t.Run(raw, func(t *testing.T) { blocked(t, raw, []string{publicIP}) })
	}
}

func TestN03(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "::1", "10.0.0.1", "fd00::1", "fe80::1", "169.254.169.254", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "100.64.0.1", "192.0.2.1", "240.0.0.1", "::ffff:192.168.1.1"} {
		t.Run(a, func(t *testing.T) {
			t.Run("literal", func(t *testing.T) { blocked(t, "http://"+net.JoinHostPort(a, "80"), []string{a}) })
			t.Run("mixed", func(t *testing.T) { blocked(t, "https://example.com", []string{publicIP, a}) })
		})
	}
}

func TestN04(t *testing.T) {
	for _, kind := range []string{"manual", "retry"} {
		t.Run(kind, func(t *testing.T) {
			p := network(t, false, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
			p.lookup = func(i int) ([]net.IP, error) {
				if i == 1 {
					return []net.IP{net.ParseIP(publicIP)}, nil
				}
				return []net.IP{net.ParseIP("127.0.0.1")}, nil
			}
			p.target(t, "http://example.com/cb")
			if kind == "manual" {
				p.deliver(t, hooks, false)
				p.deliver(t, "/api/wh", false)
			} else {
				p.token(t, boxA)
				_ = p.application.RunWebhookCycleForTest()
				retry(t, p.fixture)
			}
			p.check(t, publicIP+":80")
			p.mu.Lock()
			defer p.mu.Unlock()
			if p.queries < 2 {
				t.Error("destination must be revalidated on every attempt")
			}
		})
	}
}

func TestN05(t *testing.T) {
	for _, kind := range []string{"timeout", "empty", "dns", "cert", "proxy"} {
		t.Run(kind, func(t *testing.T) {
			t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
			p := network(t, true, func(w http.ResponseWriter, r *http.Request) {
				if kind != "proxy" {
					t.Error("unexpected request")
				}
				w.WriteHeader(204)
			})
			raw := "https://example.com/?secret=private-query-marker"
			if kind == "cert" {
				raw = "https://wrong.example.org/?secret=private-query-marker"
			}
			if kind != "cert" && kind != "proxy" {
				p.lookup = func(int) ([]net.IP, error) {
					switch kind {
					case "timeout":
						return nil, context.DeadlineExceeded
					case "empty":
						return nil, nil
					}
					return nil, errors.New("DNS unavailable")
				}
				w := p.call("POST", hooks, masterKey, jsonBody(object{"url": raw}))
				if w.Code != 503 {
					t.Errorf("temporary DNS error returned %d", w.Code)
				}
			}
			p.target(t, raw)
			p.deliver(t, hooks, kind == "proxy")
			if kind == "cert" || kind == "proxy" {
				p.check(t, publicIP+":443")
			} else {
				p.check(t)
			}
			disk := read(t, p.deliveries)
			containsAll(t, disk, "webhookId")
			excludes(t, disk, "private-query-marker", "test-signing-marker")
		})
	}
}

func TestN06(t *testing.T) {
	for _, code := range []int{301, 302, 307, 308} {
		for _, api := range []string{hooks, "/api/wh"} {
			t.Run(textID(code)+api, func(t *testing.T) {
				f := newFixture(t)
				target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("redirect followed") }))
				defer target.Close()
				source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, code) }))
				defer source.Close()
				p := networkProbe{fixture: f}
				p.target(t, source.URL)
				p.deliver(t, api, false)
				containsAll(t, read(t, f.deliveries), textID(code))
			})
		}
	}
}

// Answer the legacy net.LookupIP calls in memory as well. A permissive
// pre-flight check must reach the recording transport instead of accidentally
// passing a negative test just because the test runner has no DNS service.
func (p *networkProbe) dnsPipe(_ context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		var size uint16
		if binary.Read(server, binary.BigEndian, &size) != nil || size < 17 {
			return
		}
		q := make([]byte, size)
		if _, err := io.ReadFull(server, q); err != nil {
			return
		}
		// The standard resolver sends one question followed by optional EDNS.
		end := 12
		for end < len(q) && q[end] != 0 {
			end += 1 + int(q[end])
		}
		if end+5 > len(q) {
			return
		}
		kind := binary.BigEndian.Uint16(q[end+1:])
		answer := q[: end+5 : end+5]
		binary.BigEndian.PutUint16(answer[2:], 0x8180)
		clear(answer[6:12])
		p.mu.Lock()
		if kind == 1 {
			p.queries++
		}
		ips, err := p.lookup(max(1, p.queries))
		p.mu.Unlock()
		if err != nil {
			answer[3] = 0x83
			ips = nil
		}
		var count uint16
		for _, ip := range ips {
			var addr net.IP
			if kind == 1 {
				addr = ip.To4()
			} else if kind == 28 && ip.To4() == nil {
				addr = ip.To16()
			}
			if addr == nil {
				continue
			}
			answer = append(answer, 0xc0, 0x0c, 0, byte(kind), 0, 1, 0, 0, 0, 1, 0, byte(len(addr)))
			answer = append(answer, addr...)
			count++
		}
		binary.BigEndian.PutUint16(answer[6:], count)
		_, _ = server.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...))
	}()
	return client, nil
}
