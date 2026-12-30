package app

import (
	"errors"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	cloudflareAccountsFile = "cloudflare.json"
	maxCloudflareAccounts  = 50
	envCloudflareAccountID = "env"
)

// CloudflareAccount stores one Cloudflare API token configuration.
type CloudflareAccount struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Token     string   `json:"token"`
	Enabled   bool     `json:"enabled"`
	Domains   []string `json:"domains"`
	CreatedAt string   `json:"created_at"`
}

type cloudflareDocument struct {
	Accounts []CloudflareAccount `json:"accounts"`
}

func (a *App) cloudflareFilePath() string {
	return a.path(cloudflareAccountsFile)
}

func (a *App) readCloudflareDocument() (cloudflareDocument, error) {
	var doc cloudflareDocument
	err := readJSON(a.cloudflareFilePath(), &doc)
	if os.IsNotExist(err) {
		return cloudflareDocument{Accounts: []CloudflareAccount{}}, nil
	}
	if err != nil {
		return cloudflareDocument{}, err
	}
	if doc.Accounts == nil {
		return cloudflareDocument{}, errors.New("missing accounts")
	}
	if err := validateCloudflareAccounts(doc.Accounts); err != nil {
		return cloudflareDocument{}, err
	}
	return doc, nil
}

func validateCloudflareAccounts(accounts []CloudflareAccount) error {
	ids := map[string]bool{}
	for _, acc := range accounts {
		if acc.ID == "" || acc.ID == envCloudflareAccountID || ids[acc.ID] {
			return errors.New("invalid cloudflare account id")
		}
		ids[acc.ID] = true
		if strings.TrimSpace(acc.Token) == "" {
			return errors.New("missing cloudflare token")
		}
		for _, d := range acc.Domains {
			if !validDomain(d) {
				return errors.New("invalid cloudflare account domain")
			}
		}
	}
	return nil
}

func (a *App) saveCloudflareDocument(doc cloudflareDocument) error {
	if doc.Accounts == nil {
		doc.Accounts = []CloudflareAccount{}
	}
	return atomicWriteJSON(a.cloudflareFilePath(), doc, 0o600)
}

func envCloudflareAccount() (CloudflareAccount, bool) {
	token := strings.TrimSpace(os.Getenv("CLOUDFLARE_API_TOKEN"))
	if token == "" {
		return CloudflareAccount{}, false
	}
	return CloudflareAccount{
		ID:      envCloudflareAccountID,
		Name:    "环境变量 (CLOUDFLARE_API_TOKEN)",
		Token:   token,
		Enabled: true,
		Domains: []string{},
	}, true
}

func (a *App) allCloudflareAccounts() ([]CloudflareAccount, error) {
	doc, err := a.readCloudflareDocument()
	if err != nil {
		return nil, err
	}
	out := make([]CloudflareAccount, 0, len(doc.Accounts)+1)
	out = append(out, doc.Accounts...)
	if envAcc, ok := envCloudflareAccount(); ok {
		out = append(out, envAcc)
	}
	return out, nil
}

func maskCloudflareToken(token string) string {
	token = strings.TrimSpace(token)
	if token == "" {
		return ""
	}
	if len(token) <= 6 {
		return "****"
	}
	return "****" + token[len(token)-4:]
}

func cloudflareAccountPayload(acc CloudflareAccount) map[string]any {
	domains := acc.Domains
	if domains == nil {
		domains = []string{}
	}
	source := "config"
	readonly := false
	if acc.ID == envCloudflareAccountID {
		source = "env"
		readonly = true
	}
	return map[string]any{
		"id":         acc.ID,
		"name":       acc.Name,
		"token_hint": maskCloudflareToken(acc.Token),
		"enabled":    acc.Enabled,
		"domains":    domains,
		"created_at": acc.CreatedAt,
		"source":     source,
		"readonly":   readonly,
	}
}

func validCloudflareToken(token string) (string, bool) {
	token = strings.TrimSpace(token)
	if token == "" || len(token) > 512 || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}

func parseCloudflareAccountDomains(v any) ([]string, error) {
	if v == nil {
		return []string{}, nil
	}
	var raw []string
	switch x := v.(type) {
	case string:
		for _, part := range strings.FieldsFunc(x, func(r rune) bool {
			return r == ',' || r == '，' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
		}) {
			if p := strings.TrimSpace(part); p != "" {
				raw = append(raw, p)
			}
		}
	case []any:
		for _, item := range x {
			s, ok := item.(string)
			if !ok {
				return nil, errors.New("domains 元素必须是字符串")
			}
			if p := strings.TrimSpace(s); p != "" {
				raw = append(raw, p)
			}
		}
	default:
		return nil, errors.New("domains 必须是字符串或字符串数组")
	}
	out := make([]string, 0, len(raw))
	seen := map[string]struct{}{}
	for _, item := range raw {
		d, ok := normalizeAddDomain(item)
		if !ok {
			return nil, errors.New("无效的绑定域名: " + item)
		}
		if _, dup := seen[d]; !dup {
			seen[d] = struct{}{}
			out = append(out, d)
		}
	}
	return out, nil
}

func (a *App) listCloudflareAccounts(w http.ResponseWriter, r *http.Request) {
	if !a.requireMaster(w, r, false) {
		return
	}
	accounts, err := a.allCloudflareAccounts()
	if err != nil {
		unavailable(w)
		return
	}
	rows := make([]map[string]any, 0, len(accounts))
	for _, acc := range accounts {
		rows = append(rows, cloudflareAccountPayload(acc))
	}
	host := a.mailHost()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"accounts":        rows,
			"mail_host":       host,
			"mail_host_ready": host != "" && host != "mail.example.com",
		},
	})
}

func (a *App) createCloudflareAccount(w http.ResponseWriter, r *http.Request) {
	if !a.requireMaster(w, r, false) {
		return
	}
	var body map[string]any
	if err := decodeJSONBody(r.Body, &body); err != nil {
		problem(w, http.StatusBadRequest, "bad_request", "请求体 JSON 格式无效")
		return
	}
	rawToken, _ := body["token"].(string)
	token, ok := validCloudflareToken(rawToken)
	if !ok {
		problem(w, http.StatusBadRequest, "invalid_token", "请提供有效的 Cloudflare API Token")
		return
	}
	enabled, err := optionalBoolField(body, "enabled", true)
	if err != nil {
		problem(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	domains, err := parseCloudflareAccountDomains(body["domains"])
	if err != nil {
		problem(w, http.StatusBadRequest, "bad_domain", err.Error())
		return
	}
	name := truncateRunes(text(body["name"]), 40)
	if name == "" {
		name = "Cloudflare"
	}

	doc, err := a.readCloudflareDocument()
	if err != nil {
		unavailable(w)
		return
	}
	if len(doc.Accounts) >= maxCloudflareAccounts {
		problem(w, http.StatusBadRequest, "too_many_accounts", "Cloudflare 账号数量已达上限")
		return
	}
	acc := CloudflareAccount{
		ID:        "cf_" + randomHex(6),
		Name:      name,
		Token:     token,
		Enabled:   enabled,
		Domains:   domains,
		CreatedAt: time.Now().Format("2006-01-02 15:04"),
	}
	doc.Accounts = append(doc.Accounts, acc)
	if err := a.saveCloudflareDocument(doc); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "保存 Cloudflare 账号失败"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": cloudflareAccountPayload(acc)})
}

func (a *App) updateCloudflareAccount(w http.ResponseWriter, r *http.Request) {
	if !a.requireMaster(w, r, false) {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == envCloudflareAccountID {
		problem(w, http.StatusBadRequest, "readonly_account", "环境变量 Cloudflare 账号不可在后台修改")
		return
	}
	var body map[string]any
	if err := decodeJSONBody(r.Body, &body); err != nil {
		problem(w, http.StatusBadRequest, "bad_request", "请求体 JSON 格式无效")
		return
	}
	doc, err := a.readCloudflareDocument()
	if err != nil {
		unavailable(w)
		return
	}
	idx := -1
	for i := range doc.Accounts {
		if doc.Accounts[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		problem(w, http.StatusNotFound, "not_found", "Cloudflare 账号不存在")
		return
	}
	acc := doc.Accounts[idx]
	if _, ok := body["name"]; ok {
		name := truncateRunes(text(body["name"]), 40)
		if name == "" {
			problem(w, http.StatusBadRequest, "bad_request", "账号名称不能为空")
			return
		}
		acc.Name = name
	}
	if v, ok := body["token"]; ok {
		rawToken, isStr := v.(string)
		token, valid := validCloudflareToken(rawToken)
		if !isStr || !valid {
			problem(w, http.StatusBadRequest, "invalid_token", "请提供有效的 Cloudflare API Token")
			return
		}
		acc.Token = token
	}
	if _, ok := body["enabled"]; ok {
		enabled, err := optionalBoolField(body, "enabled", acc.Enabled)
		if err != nil {
			problem(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		acc.Enabled = enabled
	}
	if _, ok := body["domains"]; ok {
		domains, err := parseCloudflareAccountDomains(body["domains"])
		if err != nil {
			problem(w, http.StatusBadRequest, "bad_domain", err.Error())
			return
		}
		acc.Domains = domains
	}
	doc.Accounts[idx] = acc
	if err := a.saveCloudflareDocument(doc); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "保存 Cloudflare 账号失败"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": cloudflareAccountPayload(acc)})
}

func (a *App) deleteCloudflareAccount(w http.ResponseWriter, r *http.Request) {
	if !a.requireMaster(w, r, false) {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == envCloudflareAccountID {
		problem(w, http.StatusBadRequest, "readonly_account", "环境变量 Cloudflare 账号不可删除")
		return
	}
	doc, err := a.readCloudflareDocument()
	if err != nil {
		unavailable(w)
		return
	}
	kept := make([]CloudflareAccount, 0, len(doc.Accounts))
	found := false
	for _, acc := range doc.Accounts {
		if acc.ID == id {
			found = true
			continue
		}
		kept = append(kept, acc)
	}
	if !found {
		problem(w, http.StatusNotFound, "not_found", "Cloudflare 账号不存在")
		return
	}
	doc.Accounts = kept
	if err := a.saveCloudflareDocument(doc); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "保存 Cloudflare 账号失败"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) testCloudflareAccount(w http.ResponseWriter, r *http.Request) {
	if !a.requireMaster(w, r, false) {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	accounts, err := a.allCloudflareAccounts()
	if err != nil {
		unavailable(w)
		return
	}
	var target *CloudflareAccount
	for i := range accounts {
		if accounts[i].ID == id {
			target = &accounts[i]
			break
		}
	}
	if target == nil {
		problem(w, http.StatusNotFound, "not_found", "Cloudflare 账号不存在")
		return
	}
	var resp cfZonesResponse
	if err := a.cfDo(r.Context(), target.Token, http.MethodGet, "/zones?per_page=50", nil, &resp); err != nil {
		problem(w, http.StatusBadGateway, "cloudflare_error", sanitizeCFError(err, target.Token))
		return
	}
	if !resp.Success {
		problem(w, http.StatusBadGateway, "cloudflare_error", sanitizeCFError(formatCFAPIErrors(resp.Errors), target.Token))
		return
	}
	zones := make([]string, 0, len(resp.Result))
	for _, z := range resp.Result {
		if z.Name != "" {
			zones = append(zones, z.Name)
		}
	}
	total := len(zones)
	if resp.ResultInfo.TotalCount > total {
		total = resp.ResultInfo.TotalCount
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"id":          target.ID,
			"name":        target.Name,
			"valid":       true,
			"zones_count": total,
			"zones":       zones,
		},
	})
}

func (a *App) listCloudflareZones(w http.ResponseWriter, r *http.Request) {
	if !a.requireMaster(w, r, false) {
		return
	}
	accountID := strings.TrimSpace(r.URL.Query().Get("account_id"))
	accounts, err := a.resolveCloudflareAccounts(accountID)
	if err != nil {
		if accountID != "" {
			problem(w, http.StatusBadRequest, "bad_cloudflare_account", err.Error())
		} else {
			unavailable(w)
		}
		return
	}
	meta, err := a.loadDomainMeta()
	if err != nil {
		unavailable(w)
		return
	}
	addedSet := stringSet(stringSlice(meta["domains"]))
	rows := make([]map[string]any, 0)
	errs := make([]map[string]any, 0)
	for _, acc := range accounts {
		zones, fetchErr := a.fetchAccountZones(r.Context(), acc)
		if fetchErr != nil {
			errs = append(errs, map[string]any{
				"account_id":   acc.ID,
				"account_name": acc.Name,
				"error":        sanitizeCFError(fetchErr, acc.Token),
			})
			continue
		}
		for _, z := range zones {
			name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(z.Name)), ".")
			if name == "" {
				continue
			}
			rows = append(rows, map[string]any{
				"id":           z.ID,
				"name":         name,
				"status":       z.Status,
				"account_id":   acc.ID,
				"account_name": acc.Name,
				"added":        hasString(addedSet, name),
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"zones":  rows,
			"errors": errs,
		},
	})
}
