package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const defaultCloudflareBaseURL = "https://api.cloudflare.com/client/v4"

type domainDNSRecord struct {
	Domain     string   `json:"domain"`
	MX         []string `json:"mx"`
	WildcardMX []string `json:"wildcard_mx"`
}

type cloudflareDNSResult struct {
	Domain     string `json:"domain"`
	Status     string `json:"status"`
	ZoneID     string `json:"zone_id,omitempty"`
	ZoneName   string `json:"zone_name,omitempty"`
	MX         string `json:"mx,omitempty"`
	WildcardMX string `json:"wildcard_mx,omitempty"`
	Error      string `json:"error,omitempty"`
}

type cfError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cfZone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

type cfZonesResponse struct {
	Success bool      `json:"success"`
	Errors  []cfError `json:"errors"`
	Result  []cfZone  `json:"result"`
}

type cfDNSRecord struct {
	ID       string `json:"id,omitempty"`
	Type     string `json:"type"`
	Name     string `json:"name"`
	Content  string `json:"content"`
	Priority int    `json:"priority"`
	TTL      int    `json:"ttl"`
}

type cfDNSListResponse struct {
	Success bool          `json:"success"`
	Errors  []cfError     `json:"errors"`
	Result  []cfDNSRecord `json:"result"`
}

type cfDNSCreateResponse struct {
	Success bool        `json:"success"`
	Errors  []cfError   `json:"errors"`
	Result  cfDNSRecord `json:"result"`
}

// SetCloudflareForTest overrides the Cloudflare API endpoint and HTTP client in tests.
func (a *App) SetCloudflareForTest(baseURL string, client *http.Client) {
	a.cfMu.Lock()
	defer a.cfMu.Unlock()
	if baseURL == "" {
		a.cfBaseURL = defaultCloudflareBaseURL
	} else {
		a.cfBaseURL = strings.TrimRight(baseURL, "/")
	}
	if client != nil {
		a.cfClient = client
	} else {
		a.cfClient = &http.Client{Timeout: 10 * time.Second, CheckRedirect: noRedirect}
	}
}

func (a *App) cloudflareEndpoint() (string, *http.Client) {
	a.cfMu.RLock()
	defer a.cfMu.RUnlock()
	base := a.cfBaseURL
	if base == "" {
		base = defaultCloudflareBaseURL
	}
	client := a.cfClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second, CheckRedirect: noRedirect}
	}
	return base, client
}

func (a *App) mailHost() string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.cfg.MailHost)), ".")
}

func buildManualDNSRecords(domains []string, mailHost string) []domainDNSRecord {
	out := make([]domainDNSRecord, 0, len(domains))
	for _, d := range domains {
		out = append(out, domainDNSRecord{
			Domain:     d,
			MX:         []string{fmt.Sprintf("%s MX 10 %s", d, mailHost)},
			WildcardMX: []string{fmt.Sprintf("*.%s MX 10 %s", d, mailHost)},
		})
	}
	return out
}

func (a *App) syncCloudflareDNS(ctx context.Context, domains []string) []cloudflareDNSResult {
	results := make([]cloudflareDNSResult, 0, len(domains))
	if len(domains) == 0 {
		return results
	}
	token := strings.TrimSpace(os.Getenv("CLOUDFLARE_API_TOKEN"))
	if token == "" {
		for _, d := range domains {
			results = append(results, cloudflareDNSResult{Domain: d, Status: "skipped_no_token"})
		}
		return results
	}
	host := a.mailHost()
	if host == "" || host == "mail.example.com" {
		for _, d := range domains {
			results = append(results, cloudflareDNSResult{Domain: d, Status: "skipped_mail_host"})
		}
		return results
	}

	zoneCache := map[string]*cfZone{}
	for _, d := range domains {
		results = append(results, a.syncOneDomainCloudflare(ctx, token, host, d, zoneCache))
	}
	return results
}

func (a *App) syncOneDomainCloudflare(ctx context.Context, token, mailHost, domain string, zoneCache map[string]*cfZone) cloudflareDNSResult {
	zone, err := a.findCloudflareZone(ctx, token, domain, zoneCache)
	if err != nil {
		return cloudflareDNSResult{Domain: domain, Status: "error", Error: sanitizeCFError(err, token)}
	}
	if zone == nil {
		return cloudflareDNSResult{Domain: domain, Status: "zone_not_found"}
	}

	mxState, err := a.inspectCloudflareMX(ctx, token, zone.ID, domain, mailHost)
	if err != nil {
		return cloudflareDNSResult{
			Domain: domain, Status: "error", ZoneID: zone.ID, ZoneName: zone.Name,
			Error: sanitizeCFError(err, token),
		}
	}
	wildName := "*." + domain
	wildState, err := a.inspectCloudflareMX(ctx, token, zone.ID, wildName, mailHost)
	if err != nil {
		return cloudflareDNSResult{
			Domain: domain, Status: "error", ZoneID: zone.ID, ZoneName: zone.Name,
			MX: mxState, Error: sanitizeCFError(err, token),
		}
	}

	if mxState == "conflict" || wildState == "conflict" {
		return cloudflareDNSResult{
			Domain:     domain,
			Status:     "conflict",
			ZoneID:     zone.ID,
			ZoneName:   zone.Name,
			MX:         mxState,
			WildcardMX: wildState,
		}
	}

	if mxState == "missing" {
		if err := a.createCloudflareMX(ctx, token, zone.ID, domain, mailHost); err != nil {
			return cloudflareDNSResult{
				Domain: domain, Status: "error", ZoneID: zone.ID, ZoneName: zone.Name,
				MX: "error", WildcardMX: wildState, Error: sanitizeCFError(err, token),
			}
		}
		mxState = "created"
	}
	if wildState == "missing" {
		if err := a.createCloudflareMX(ctx, token, zone.ID, wildName, mailHost); err != nil {
			return cloudflareDNSResult{
				Domain: domain, Status: "error", ZoneID: zone.ID, ZoneName: zone.Name,
				MX: mxState, WildcardMX: "error", Error: sanitizeCFError(err, token),
			}
		}
		wildState = "created"
	}

	status := "exists"
	if mxState == "created" || wildState == "created" {
		status = "created"
	}
	return cloudflareDNSResult{
		Domain:     domain,
		Status:     status,
		ZoneID:     zone.ID,
		ZoneName:   zone.Name,
		MX:         mxState,
		WildcardMX: wildState,
	}
}

func zoneCandidates(domain string) []string {
	parts := strings.Split(domain, ".")
	if len(parts) < 2 {
		return nil
	}
	out := make([]string, 0, len(parts)-1)
	for i := 0; i <= len(parts)-2; i++ {
		out = append(out, strings.Join(parts[i:], "."))
	}
	return out
}

func (a *App) findCloudflareZone(ctx context.Context, token, domain string, cache map[string]*cfZone) (*cfZone, error) {
	for _, candidate := range zoneCandidates(domain) {
		if cached, ok := cache[candidate]; ok {
			if cached != nil {
				return cached, nil
			}
			continue
		}
		q := url.Values{}
		q.Set("name", candidate)
		var resp cfZonesResponse
		if err := a.cfDo(ctx, token, http.MethodGet, "/zones?"+q.Encode(), nil, &resp); err != nil {
			return nil, err
		}
		if !resp.Success {
			return nil, formatCFAPIErrors(resp.Errors)
		}
		var picked *cfZone
		for i := range resp.Result {
			z := resp.Result[i]
			if !strings.EqualFold(strings.TrimSuffix(z.Name, "."), candidate) || z.ID == "" {
				continue
			}
			if picked == nil || strings.EqualFold(z.Status, "active") {
				cp := z
				picked = &cp
				if strings.EqualFold(z.Status, "active") {
					break
				}
			}
		}
		cache[candidate] = picked
		if picked != nil {
			return picked, nil
		}
	}
	return nil, nil
}

func (a *App) inspectCloudflareMX(ctx context.Context, token, zoneID, recordName, mailHost string) (string, error) {
	q := url.Values{}
	q.Set("type", "MX")
	q.Set("name", recordName)
	var resp cfDNSListResponse
	path := "/zones/" + url.PathEscape(zoneID) + "/dns_records?" + q.Encode()
	if err := a.cfDo(ctx, token, http.MethodGet, path, nil, &resp); err != nil {
		return "", err
	}
	if !resp.Success {
		return "", formatCFAPIErrors(resp.Errors)
	}
	hasTarget := false
	hasOther := false
	for _, rec := range resp.Result {
		if !strings.EqualFold(rec.Type, "MX") {
			continue
		}
		name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rec.Name)), ".")
		if name != recordName {
			continue
		}
		content := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rec.Content)), ".")
		if content == mailHost {
			hasTarget = true
		} else {
			hasOther = true
		}
	}
	if hasOther {
		return "conflict", nil
	}
	if hasTarget {
		return "exists", nil
	}
	return "missing", nil
}

func (a *App) createCloudflareMX(ctx context.Context, token, zoneID, recordName, mailHost string) error {
	payload := cfDNSRecord{
		Type:     "MX",
		Name:     recordName,
		Content:  mailHost,
		Priority: 10,
		TTL:      300,
	}
	var resp cfDNSCreateResponse
	path := "/zones/" + url.PathEscape(zoneID) + "/dns_records"
	if err := a.cfDo(ctx, token, http.MethodPost, path, payload, &resp); err != nil {
		return err
	}
	if !resp.Success {
		return formatCFAPIErrors(resp.Errors)
	}
	return nil
}

func (a *App) cfDo(ctx context.Context, token, method, path string, body any, dst any) error {
	base, client := a.cloudflareEndpoint()
	var reqBody io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reqBody = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, reqBody)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 2<<20))
	if err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		var errDoc struct {
			Errors []cfError `json:"errors"`
		}
		if json.Unmarshal(data, &errDoc) == nil && len(errDoc.Errors) > 0 {
			return fmt.Errorf("cloudflare HTTP %d: %w", res.StatusCode, formatCFAPIErrors(errDoc.Errors))
		}
		return fmt.Errorf("cloudflare HTTP %d", res.StatusCode)
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return fmt.Errorf("invalid cloudflare response: %w", err)
	}
	return nil
}

func formatCFAPIErrors(errs []cfError) error {
	if len(errs) == 0 {
		return errors.New("cloudflare api returned success=false")
	}
	parts := make([]string, 0, len(errs))
	for _, e := range errs {
		if e.Message != "" {
			if e.Code != 0 {
				parts = append(parts, fmt.Sprintf("%d: %s", e.Code, e.Message))
			} else {
				parts = append(parts, e.Message)
			}
		}
	}
	if len(parts) == 0 {
		return errors.New("cloudflare api error")
	}
	return errors.New(strings.Join(parts, "; "))
}

func sanitizeCFError(err error, token string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if token != "" {
		msg = strings.ReplaceAll(msg, token, "[redacted]")
	}
	return msg
}
