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
	Domain      string `json:"domain"`
	Status      string `json:"status"`
	AccountID   string `json:"account_id,omitempty"`
	AccountName string `json:"account_name,omitempty"`
	ZoneID      string `json:"zone_id,omitempty"`
	ZoneName    string `json:"zone_name,omitempty"`
	MX          string `json:"mx,omitempty"`
	WildcardMX  string `json:"wildcard_mx,omitempty"`
	Error       string `json:"error,omitempty"`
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

type cfResultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	TotalPages int `json:"total_pages"`
	TotalCount int `json:"total_count"`
}

type cfZonesResponse struct {
	Success    bool         `json:"success"`
	Errors     []cfError    `json:"errors"`
	Result     []cfZone     `json:"result"`
	ResultInfo cfResultInfo `json:"result_info"`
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

func (a *App) resolveCloudflareAccounts(accountID string) ([]CloudflareAccount, error) {
	all, err := a.allCloudflareAccounts()
	if err != nil {
		return nil, err
	}
	if accountID != "" {
		for _, acc := range all {
			if acc.ID == accountID {
				if !acc.Enabled {
					return nil, errors.New("指定的 Cloudflare 账号已停用")
				}
				return []CloudflareAccount{acc}, nil
			}
		}
		return nil, errors.New("指定的 Cloudflare 账号不存在")
	}
	enabled := make([]CloudflareAccount, 0, len(all))
	for _, acc := range all {
		if acc.Enabled && strings.TrimSpace(acc.Token) != "" {
			enabled = append(enabled, acc)
		}
	}
	return enabled, nil
}

func (a *App) syncCloudflareDNS(ctx context.Context, domains []string, accounts []CloudflareAccount, explicitAccount bool) []cloudflareDNSResult {
	results := make([]cloudflareDNSResult, 0, len(domains))
	if len(domains) == 0 {
		return results
	}
	if len(accounts) == 0 {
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

	zoneCache := make(map[string]map[string]*cfZone, len(accounts))
	for _, acc := range accounts {
		zoneCache[acc.ID] = map[string]*cfZone{}
	}
	for _, d := range domains {
		results = append(results, a.syncOneDomainCloudflareMulti(ctx, accounts, explicitAccount, host, d, zoneCache))
	}
	return results
}

type cfZoneHit struct {
	account CloudflareAccount
	zone    *cfZone
}

func boundAccountsForDomain(accounts []CloudflareAccount, domain string) []CloudflareAccount {
	bestLen := 0
	var matched []CloudflareAccount
	for _, acc := range accounts {
		accBest := 0
		for _, root := range acc.Domains {
			if within(domain, root) && len(root) > accBest {
				accBest = len(root)
			}
		}
		if accBest == 0 {
			continue
		}
		if accBest > bestLen {
			bestLen = accBest
			matched = []CloudflareAccount{acc}
		} else if accBest == bestLen {
			matched = append(matched, acc)
		}
	}
	return matched
}

type cloudflareTXTResult struct {
	Status      string `json:"status"`
	AccountID   string `json:"account_id,omitempty"`
	AccountName string `json:"account_name,omitempty"`
	ZoneID      string `json:"zone_id,omitempty"`
	ZoneName    string `json:"zone_name,omitempty"`
	RecordName  string `json:"record_name,omitempty"`
	Error       string `json:"error,omitempty"`
}

func (a *App) resolveZoneAcrossAccounts(ctx context.Context, accounts []CloudflareAccount, explicitAccount bool, domain string, zoneCache map[string]map[string]*cfZone) (*CloudflareAccount, *cfZone, string, string) {
	if explicitAccount || len(accounts) == 1 {
		acc := accounts[0]
		zone, err := a.findCloudflareZone(ctx, acc.Token, domain, zoneCache[acc.ID])
		if err != nil {
			return &acc, nil, "error", sanitizeCFError(err, acc.Token)
		}
		if zone == nil {
			return &acc, nil, "zone_not_found", ""
		}
		return &acc, zone, "", ""
	}

	resolveGroup := func(group []CloudflareAccount, final bool) (*CloudflareAccount, *cfZone, string, string, bool) {
		var hits []cfZoneHit
		var errMsgs []string
		tokens := make([]string, 0, len(group))
		for _, acc := range group {
			tokens = append(tokens, acc.Token)
			zone, err := a.findCloudflareZone(ctx, acc.Token, domain, zoneCache[acc.ID])
			if err != nil {
				errMsgs = append(errMsgs, fmt.Sprintf("%s: %s", acc.Name, sanitizeCFError(err, acc.Token)))
				continue
			}
			if zone != nil {
				hits = append(hits, cfZoneHit{account: acc, zone: zone})
			}
		}
		if len(hits) == 0 {
			if !final && len(errMsgs) == 0 {
				return nil, nil, "", "", false
			}
			if len(errMsgs) > 0 {
				return nil, nil, "error", sanitizeCFErrorList(strings.Join(errMsgs, "; "), tokens), true
			}
			return nil, nil, "zone_not_found", "", true
		}
		chosen := hits
		if len(hits) > 1 {
			var active []cfZoneHit
			for _, h := range hits {
				if strings.EqualFold(h.zone.Status, "active") {
					active = append(active, h)
				}
			}
			if len(active) > 0 {
				chosen = active
			}
		}
		if len(chosen) > 1 {
			names := make([]string, 0, len(chosen))
			for _, h := range chosen {
				names = append(names, h.account.Name)
			}
			return nil, nil, "ambiguous_zone", "多个 Cloudflare 账号存在同名 Zone（" + strings.Join(names, "、") + "），请手动指定账号", true
		}
		acc := chosen[0].account
		return &acc, chosen[0].zone, "", "", true
	}

	bound := boundAccountsForDomain(accounts, domain)
	if len(bound) > 0 {
		if acc, zone, st, errMsg, decided := resolveGroup(bound, false); decided {
			return acc, zone, st, errMsg
		}
	}
	boundSet := map[string]bool{}
	for _, acc := range bound {
		boundSet[acc.ID] = true
	}
	rest := make([]CloudflareAccount, 0, len(accounts))
	for _, acc := range accounts {
		if !boundSet[acc.ID] {
			rest = append(rest, acc)
		}
	}
	if len(rest) == 0 {
		return nil, nil, "zone_not_found", ""
	}
	acc, zone, st, errMsg, _ := resolveGroup(rest, true)
	return acc, zone, st, errMsg
}

func (a *App) syncCloudflareTXT(ctx context.Context, domain, recordName, value string, accounts []CloudflareAccount, explicitAccount bool) cloudflareTXTResult {
	if len(accounts) == 0 {
		return cloudflareTXTResult{Status: "skipped_no_token", RecordName: recordName}
	}
	zoneCache := make(map[string]map[string]*cfZone, len(accounts))
	for _, acc := range accounts {
		zoneCache[acc.ID] = map[string]*cfZone{}
	}
	acc, zone, errStatus, errMsg := a.resolveZoneAcrossAccounts(ctx, accounts, explicitAccount, domain, zoneCache)
	if errStatus != "" {
		res := cloudflareTXTResult{Status: errStatus, RecordName: recordName, Error: errMsg}
		if acc != nil {
			res.AccountID = acc.ID
			res.AccountName = acc.Name
		}
		return res
	}

	q := url.Values{}
	q.Set("type", "TXT")
	q.Set("name", recordName)
	var listResp cfDNSListResponse
	listPath := "/zones/" + url.PathEscape(zone.ID) + "/dns_records?" + q.Encode()
	if err := a.cfDo(ctx, acc.Token, http.MethodGet, listPath, nil, &listResp); err != nil {
		return cloudflareTXTResult{
			Status: "error", AccountID: acc.ID, AccountName: acc.Name,
			ZoneID: zone.ID, ZoneName: zone.Name, RecordName: recordName,
			Error: sanitizeCFError(err, acc.Token),
		}
	}
	if !listResp.Success {
		return cloudflareTXTResult{
			Status: "error", AccountID: acc.ID, AccountName: acc.Name,
			ZoneID: zone.ID, ZoneName: zone.Name, RecordName: recordName,
			Error: sanitizeCFError(formatCFAPIErrors(listResp.Errors), acc.Token),
		}
	}

	var staleID string
	for _, rec := range listResp.Result {
		if !strings.EqualFold(rec.Type, "TXT") {
			continue
		}
		name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rec.Name)), ".")
		if name != recordName {
			continue
		}
		content := strings.Trim(strings.TrimSpace(rec.Content), "\"")
		if content == value {
			return cloudflareTXTResult{
				Status: "exists", AccountID: acc.ID, AccountName: acc.Name,
				ZoneID: zone.ID, ZoneName: zone.Name, RecordName: recordName,
			}
		}
		if staleID == "" && strings.HasPrefix(content, "mailbucket-verification=") && rec.ID != "" {
			staleID = rec.ID
		}
	}

	payload := cfDNSRecord{
		Type:    "TXT",
		Name:    recordName,
		Content: value,
		TTL:     120,
	}
	var writeResp cfDNSCreateResponse
	if staleID != "" {
		updatePath := "/zones/" + url.PathEscape(zone.ID) + "/dns_records/" + url.PathEscape(staleID)
		if err := a.cfDo(ctx, acc.Token, http.MethodPut, updatePath, payload, &writeResp); err != nil {
			return cloudflareTXTResult{
				Status: "error", AccountID: acc.ID, AccountName: acc.Name,
				ZoneID: zone.ID, ZoneName: zone.Name, RecordName: recordName,
				Error: sanitizeCFError(err, acc.Token),
			}
		}
		if !writeResp.Success {
			return cloudflareTXTResult{
				Status: "error", AccountID: acc.ID, AccountName: acc.Name,
				ZoneID: zone.ID, ZoneName: zone.Name, RecordName: recordName,
				Error: sanitizeCFError(formatCFAPIErrors(writeResp.Errors), acc.Token),
			}
		}
		return cloudflareTXTResult{
			Status: "updated", AccountID: acc.ID, AccountName: acc.Name,
			ZoneID: zone.ID, ZoneName: zone.Name, RecordName: recordName,
		}
	}

	createPath := "/zones/" + url.PathEscape(zone.ID) + "/dns_records"
	if err := a.cfDo(ctx, acc.Token, http.MethodPost, createPath, payload, &writeResp); err != nil {
		return cloudflareTXTResult{
			Status: "error", AccountID: acc.ID, AccountName: acc.Name,
			ZoneID: zone.ID, ZoneName: zone.Name, RecordName: recordName,
			Error: sanitizeCFError(err, acc.Token),
		}
	}
	if !writeResp.Success {
		return cloudflareTXTResult{
			Status: "error", AccountID: acc.ID, AccountName: acc.Name,
			ZoneID: zone.ID, ZoneName: zone.Name, RecordName: recordName,
			Error: sanitizeCFError(formatCFAPIErrors(writeResp.Errors), acc.Token),
		}
	}
	return cloudflareTXTResult{
		Status: "created", AccountID: acc.ID, AccountName: acc.Name,
		ZoneID: zone.ID, ZoneName: zone.Name, RecordName: recordName,
	}
}

func (a *App) fetchAccountZones(ctx context.Context, acc CloudflareAccount) ([]cfZone, error) {
	const maxPages = 20
	var out []cfZone
	for page := 1; page <= maxPages; page++ {
		var resp cfZonesResponse
		path := fmt.Sprintf("/zones?per_page=50&page=%d", page)
		if err := a.cfDo(ctx, acc.Token, http.MethodGet, path, nil, &resp); err != nil {
			return nil, err
		}
		if !resp.Success {
			return nil, formatCFAPIErrors(resp.Errors)
		}
		out = append(out, resp.Result...)
		if resp.ResultInfo.TotalPages <= page || len(resp.Result) == 0 {
			break
		}
	}
	return out, nil
}

func (a *App) syncOneDomainCloudflareMulti(ctx context.Context, accounts []CloudflareAccount, explicitAccount bool, mailHost, domain string, zoneCache map[string]map[string]*cfZone) cloudflareDNSResult {
	acc, zone, errStatus, errMsg := a.resolveZoneAcrossAccounts(ctx, accounts, explicitAccount, domain, zoneCache)
	if errStatus != "" {
		res := cloudflareDNSResult{Domain: domain, Status: errStatus, Error: errMsg}
		if acc != nil {
			res.AccountID = acc.ID
			res.AccountName = acc.Name
		}
		return res
	}
	return a.syncWithKnownZone(ctx, *acc, zone, mailHost, domain)
}

func (a *App) syncWithKnownZone(ctx context.Context, acc CloudflareAccount, zone *cfZone, mailHost, domain string) cloudflareDNSResult {
	mxState, err := a.inspectCloudflareMX(ctx, acc.Token, zone.ID, domain, mailHost)
	if err != nil {
		return cloudflareDNSResult{
			Domain: domain, Status: "error", AccountID: acc.ID, AccountName: acc.Name,
			ZoneID: zone.ID, ZoneName: zone.Name, Error: sanitizeCFError(err, acc.Token),
		}
	}
	wildName := "*." + domain
	wildState, err := a.inspectCloudflareMX(ctx, acc.Token, zone.ID, wildName, mailHost)
	if err != nil {
		return cloudflareDNSResult{
			Domain: domain, Status: "error", AccountID: acc.ID, AccountName: acc.Name,
			ZoneID: zone.ID, ZoneName: zone.Name, MX: mxState, Error: sanitizeCFError(err, acc.Token),
		}
	}

	if mxState == "conflict" || wildState == "conflict" {
		return cloudflareDNSResult{
			Domain:      domain,
			Status:      "conflict",
			AccountID:   acc.ID,
			AccountName: acc.Name,
			ZoneID:      zone.ID,
			ZoneName:    zone.Name,
			MX:          mxState,
			WildcardMX:  wildState,
		}
	}

	if mxState == "missing" {
		if err := a.createCloudflareMX(ctx, acc.Token, zone.ID, domain, mailHost); err != nil {
			return cloudflareDNSResult{
				Domain: domain, Status: "error", AccountID: acc.ID, AccountName: acc.Name,
				ZoneID: zone.ID, ZoneName: zone.Name, MX: "error", WildcardMX: wildState,
				Error: sanitizeCFError(err, acc.Token),
			}
		}
		mxState = "created"
	}
	if wildState == "missing" {
		if err := a.createCloudflareMX(ctx, acc.Token, zone.ID, wildName, mailHost); err != nil {
			return cloudflareDNSResult{
				Domain: domain, Status: "error", AccountID: acc.ID, AccountName: acc.Name,
				ZoneID: zone.ID, ZoneName: zone.Name, MX: mxState, WildcardMX: "error",
				Error: sanitizeCFError(err, acc.Token),
			}
		}
		wildState = "created"
	}

	status := "exists"
	if mxState == "created" || wildState == "created" {
		status = "created"
	}
	return cloudflareDNSResult{
		Domain:      domain,
		Status:      status,
		AccountID:   acc.ID,
		AccountName: acc.Name,
		ZoneID:      zone.ID,
		ZoneName:    zone.Name,
		MX:          mxState,
		WildcardMX:  wildState,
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

func sanitizeCFErrorList(msg string, tokens []string) string {
	for _, token := range tokens {
		if token != "" {
			msg = strings.ReplaceAll(msg, token, "[redacted]")
		}
	}
	return msg
}
