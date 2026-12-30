package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type webhookNetwork struct {
	resolve func(string) ([]net.IP, error)
	dial    func(context.Context, string, string) (net.Conn, error)
	roots   *x509.CertPool
}

func (a *App) SetWebhookNetworkForTest(resolve func(string) ([]net.IP, error), dial func(context.Context, string, string) (net.Conn, error), roots *x509.CertPool) {
	a.network = webhookNetwork{resolve, dial, roots}
}
func publicIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.Is6() && !netip.MustParsePrefix("2000::/3").Contains(addr) {
		return false
	}
	for _, block := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"} {
		if netip.MustParsePrefix(block).Contains(addr) {
			return false
		}
	}
	return true
}

// A fresh transport pins the validated address while the original URL supplies Host and TLS SNI.
func (a *App) webhookClient(raw string, validateOnly bool) (*http.Client, int) {
	u, e := url.Parse(raw)
	if e != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.Contains(u.Host, "%") || strings.HasSuffix(u.Host, ":") || u.Scheme != "https" && u.Scheme != "http" {
		return nil, 400
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	if n, e := strconv.Atoi(port); e != nil || n < 1 || n > 65535 {
		return nil, 400
	}
	if a.cfg.AllowPrivateWebhooks && validateOnly {
		return nil, 200
	}
	host := u.Hostname()
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else if a.network.resolve != nil {
		ips, e = a.network.resolve(host)
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		ips, e = net.DefaultResolver.LookupIP(ctx, "ip", host)
	}
	if e != nil || len(ips) == 0 {
		return nil, 503
	}
	for _, ip := range ips {
		if !a.cfg.AllowPrivateWebhooks && !publicIP(ip) {
			return nil, 400
		}
	}
	addr := net.JoinHostPort(ips[0].String(), port)
	dial := a.network.dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	}
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: a.network.roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) { return dial(ctx, network, addr) }}
	return &http.Client{Timeout: 8 * time.Second, Transport: tr, CheckRedirect: noRedirect}, 200
}
func (a *App) validateURL(w http.ResponseWriter, raw string) bool {
	_, status := a.webhookClient(raw, true)
	if status != 200 {
		problem(w, status, "invalid_url", "invalid or unavailable http(s) destination")
		return false
	}
	return true
}
