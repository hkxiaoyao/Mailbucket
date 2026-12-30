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

// CloudflareAccount holds one Cloudflare API token configuration in memory.
// Plaintext Token is never serialized to disk; persisted records use enc + token_enc.
type CloudflareAccount struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Token        string   `json:"-"`
	Enc          string   `json:"enc,omitempty"`
	TokenEnc     string   `json:"token_enc,omitempty"`
	TokenHint    string   `json:"token_hint,omitempty"`
	Enabled      bool     `json:"enabled"`
	Domains      []string `json:"domains"`
	CreatedAt    string   `json:"created_at"`
	DecryptError bool     `json:"-"`
}

// storedCloudflareAccount is the on-disk schema, accepting legacy plaintext "token"
// strictly for automatic migration to enc="v1" + token_enc.
type storedCloudflareAccount struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	LegacyToken string   `json:"token,omitempty"`
	Enc         string   `json:"enc,omitempty"`
	TokenEnc    string   `json:"token_enc,omitempty"`
	TokenHint   string   `json:"token_hint,omitempty"`
	Enabled     bool     `json:"enabled"`
	Domains     []string `json:"domains"`
	CreatedAt   string   `json:"created_at"`
}

type storedCloudflareDocument struct {
	Accounts []storedCloudflareAccount `json:"accounts"`
}

type cloudflareDocument struct {
	Accounts []CloudflareAccount
}

func (a *App) cloudflareFilePath() string {
	return a.path(cloudflareAccountsFile)
}

func validateStoredCloudflareAccounts(accounts []storedCloudflareAccount) error {
	ids := map[string]bool{}
	for _, acc := range accounts {
		if acc.ID == "" || acc.ID == envCloudflareAccountID || ids[acc.ID] {
			return errors.New("invalid cloudflare account id")
		}
		ids[acc.ID] = true
		hasLegacy := strings.TrimSpace(acc.LegacyToken) != ""
		hasEnc := acc.Enc != "" && strings.TrimSpace(acc.TokenEnc) != ""
		if !hasLegacy && !hasEnc {
			return errors.New("missing cloudflare token")
		}
		if hasEnc && acc.Enc != cfEncVersionV1 {
			return errors.New("unsupported cloudflare token encryption version")
		}
		for _, d := range acc.Domains {
			if !validDomain(d) {
				return errors.New("invalid cloudflare account domain")
			}
		}
	}
	return nil
}

func (a *App) readStoredCloudflareDocument() (storedCloudflareDocument, bool, error) {
	var doc storedCloudflareDocument
	err := readJSON(a.cloudflareFilePath(), &doc)
	if os.IsNotExist(err) {
		return storedCloudflareDocument{Accounts: []storedCloudflareAccount{}}, false, nil
	}
	if err != nil {
		return storedCloudflareDocument{}, false, err
	}
	if doc.Accounts == nil {
		return storedCloudflareDocument{}, false, errors.New("missing accounts")
	}
	if err := validateStoredCloudflareAccounts(doc.Accounts); err != nil {
		return storedCloudflareDocument{}, false, err
	}
	needsMigration := false
	for _, acc := range doc.Accounts {
		if strings.TrimSpace(acc.LegacyToken) != "" {
			needsMigration = true
			break
		}
	}
	return doc, needsMigration, nil
}

func (a *App) saveStoredCloudflareDocument(doc storedCloudflareDocument) error {
	if e := a.fault("cloudflare.write"); e != nil {
		return e
	}
	if doc.Accounts == nil {
		doc.Accounts = []storedCloudflareAccount{}
	}
	for i := range doc.Accounts {
		if doc.Accounts[i].LegacyToken != "" {
			return errors.New("refusing to write plaintext cloudflare token")
		}
		if doc.Accounts[i].Enc != cfEncVersionV1 || doc.Accounts[i].TokenEnc == "" {
			return errors.New("missing encrypted cloudflare token")
		}
	}
	return atomicWriteJSON(a.cloudflareFilePath(), doc, 0o600)
}

// migrateCloudflareTokens encrypts any legacy plaintext tokens in cloudflare.json to enc="v1".
// Fails closed if encryption or persistence fails so tokens are never silently dropped.
func (a *App) migrateCloudflareTokens() error {
	doc, needsMigration, err := a.readStoredCloudflareDocument()
	if err != nil || !needsMigration {
		return err
	}
	master := a.masterKey()
	if master == "" {
		return errors.New("missing master key for cloudflare token migration")
	}
	for i := range doc.Accounts {
		raw := strings.TrimSpace(doc.Accounts[i].LegacyToken)
		if raw == "" {
			continue
		}
		enc, err := encryptCloudflareToken(master, doc.Accounts[i].ID, raw)
		if err != nil {
			return err
		}
		doc.Accounts[i].Enc = cfEncVersionV1
		doc.Accounts[i].TokenEnc = enc
		doc.Accounts[i].TokenHint = maskCloudflareToken(raw)
		doc.Accounts[i].LegacyToken = ""
	}
	return a.saveStoredCloudflareDocument(doc)
}

func (a *App) loadCloudflareDocument(allowDecryptError bool) (cloudflareDocument, error) {
	if err := a.migrateCloudflareTokens(); err != nil {
		return cloudflareDocument{}, err
	}
	stored, _, err := a.readStoredCloudflareDocument()
	if err != nil {
		return cloudflareDocument{}, err
	}
	master := a.masterKey()
	out := make([]CloudflareAccount, 0, len(stored.Accounts))
	for _, s := range stored.Accounts {
		acc := CloudflareAccount{
			ID:        s.ID,
			Name:      s.Name,
			Enc:       s.Enc,
			TokenEnc:  s.TokenEnc,
			TokenHint: s.TokenHint,
			Enabled:   s.Enabled,
			Domains:   append([]string(nil), s.Domains...),
			CreatedAt: s.CreatedAt,
		}
		plain, decErr := decryptCloudflareToken(master, s.ID, s.Enc, s.TokenEnc)
		if decErr != nil {
			if !allowDecryptError {
				return cloudflareDocument{}, errCloudflareDecrypt
			}
			acc.DecryptError = true
		} else {
			acc.Token = plain
			if acc.TokenHint == "" {
				acc.TokenHint = maskCloudflareToken(plain)
			}
		}
		out = append(out, acc)
	}
	return cloudflareDocument{Accounts: out}, nil
}

func (a *App) readCloudflareDocument() (cloudflareDocument, error) {
	return a.loadCloudflareDocument(false)
}

func (a *App) saveCloudflareDocument(doc cloudflareDocument) error {
	master := a.masterKey()
	stored := make([]storedCloudflareAccount, 0, len(doc.Accounts))
	for _, acc := range doc.Accounts {
		if acc.ID == envCloudflareAccountID {
			continue
		}
		encVer := acc.Enc
		tokEnc := acc.TokenEnc
		hint := acc.TokenHint
		if strings.TrimSpace(acc.Token) != "" {
			var err error
			tokEnc, err = encryptCloudflareToken(master, acc.ID, acc.Token)
			if err != nil {
				return err
			}
			encVer = cfEncVersionV1
			hint = maskCloudflareToken(acc.Token)
		}
		domains := acc.Domains
		if domains == nil {
			domains = []string{}
		}
		stored = append(stored, storedCloudflareAccount{
			ID:        acc.ID,
			Name:      acc.Name,
			Enc:       encVer,
			TokenEnc:  tokEnc,
			TokenHint: hint,
			Enabled:   acc.Enabled,
			Domains:   domains,
			CreatedAt: acc.CreatedAt,
		})
	}
	return a.saveStoredCloudflareDocument(storedCloudflareDocument{Accounts: stored})
}

func envCloudflareAccount() (CloudflareAccount, bool) {
	token := strings.TrimSpace(os.Getenv("CLOUDFLARE_API_TOKEN"))
	if token == "" {
		return CloudflareAccount{}, false
	}
	return CloudflareAccount{
		ID:        envCloudflareAccountID,
		Name:      "环境变量 (CLOUDFLARE_API_TOKEN)",
		Token:     token,
		TokenHint: maskCloudflareToken(token),
		Enabled:   true,
		Domains:   []string{},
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
	hint := acc.TokenHint
	if hint == "" && acc.Token != "" {
		hint = maskCloudflareToken(acc.Token)
	}
	return map[string]any{
		"id":            acc.ID,
		"name":          acc.Name,
		"token_hint":    hint,
		"enabled":       acc.Enabled,
		"domains":       domains,
		"created_at":    acc.CreatedAt,
		"source":        source,
		"readonly":      readonly,
		"enc":           acc.Enc,
		"decrypt_error": acc.DecryptError,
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
	doc, err := a.loadCloudflareDocument(true)
	if err != nil {
		unavailable(w)
		return
	}
	accounts := append([]CloudflareAccount(nil), doc.Accounts...)
	if envAcc, ok := envCloudflareAccount(); ok {
		accounts = append(accounts, envAcc)
	}
	rows := make([]map[string]any, 0, len(accounts))
	rekeyRequired := false
	for _, acc := range accounts {
		if acc.DecryptError {
			rekeyRequired = true
		}
		rows = append(rows, cloudflareAccountPayload(acc))
	}
	host := a.mailHost()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"accounts":        rows,
			"mail_host":       host,
			"mail_host_ready": host != "" && host != "mail.example.com",
			"rekey_required":  rekeyRequired,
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

	doc, err := a.loadCloudflareDocument(true)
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
		Enc:       cfEncVersionV1,
		TokenHint: maskCloudflareToken(token),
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
	doc, err := a.loadCloudflareDocument(true)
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
		acc.Enc = cfEncVersionV1
		acc.TokenHint = maskCloudflareToken(token)
		acc.DecryptError = false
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
	doc, err := a.loadCloudflareDocument(true)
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

func (a *App) rekeyCloudflareAccounts(w http.ResponseWriter, r *http.Request) {
	if !a.requireMaster(w, r, false) {
		return
	}
	var body map[string]any
	if err := decodeJSONBody(r.Body, &body); err != nil {
		problem(w, http.StatusBadRequest, "bad_request", "请求体 JSON 格式无效")
		return
	}
	oldMaster, _ := body["old_master_key"].(string)
	oldMaster = strings.TrimSpace(oldMaster)
	if oldMaster == "" {
		problem(w, http.StatusBadRequest, "missing_old_master_key", "请提供原主密码 old_master_key")
		return
	}
	stored, _, err := a.readStoredCloudflareDocument()
	if err != nil {
		unavailable(w)
		return
	}
	currentMaster := a.masterKey()
	if currentMaster == "" {
		unavailable(w)
		return
	}
	rekeyed := 0
	for i := range stored.Accounts {
		s := &stored.Accounts[i]
		var plain string
		if strings.TrimSpace(s.LegacyToken) != "" {
			plain = strings.TrimSpace(s.LegacyToken)
		} else {
			// Accept records already encrypted with currentMaster OR oldMaster.
			if p, decErr := decryptCloudflareToken(currentMaster, s.ID, s.Enc, s.TokenEnc); decErr == nil {
				plain = p
			} else if p, decErr := decryptCloudflareToken(oldMaster, s.ID, s.Enc, s.TokenEnc); decErr == nil {
				plain = p
			} else {
				problem(w, http.StatusBadRequest, "decrypt_failed", "原主密码错误或密文损坏，无法解密账号 "+s.Name)
				return
			}
		}
		enc, encErr := encryptCloudflareToken(currentMaster, s.ID, plain)
		if encErr != nil {
			unavailable(w)
			return
		}
		s.Enc = cfEncVersionV1
		s.TokenEnc = enc
		s.TokenHint = maskCloudflareToken(plain)
		s.LegacyToken = ""
		rekeyed++
	}
	if err := a.saveStoredCloudflareDocument(stored); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "重新加密保存失败"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"rekeyed": rekeyed}})
}

func (a *App) testCloudflareAccount(w http.ResponseWriter, r *http.Request) {
	if !a.requireMaster(w, r, false) {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == envCloudflareAccountID {
		envAcc, ok := envCloudflareAccount()
		if !ok {
			problem(w, http.StatusNotFound, "not_found", "环境变量 Cloudflare 账号未配置")
			return
		}
		a.runCloudflareAccountTest(w, r, envAcc)
		return
	}
	doc, err := a.loadCloudflareDocument(true)
	if err != nil {
		unavailable(w)
		return
	}
	for _, acc := range doc.Accounts {
		if acc.ID == id {
			if acc.DecryptError {
				problem(w, http.StatusConflict, "cloudflare_decrypt_failed", errCloudflareDecrypt.Error())
				return
			}
			a.runCloudflareAccountTest(w, r, acc)
			return
		}
	}
	problem(w, http.StatusNotFound, "not_found", "Cloudflare 账号不存在")
}

func (a *App) runCloudflareAccountTest(w http.ResponseWriter, r *http.Request, target CloudflareAccount) {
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
		if errors.Is(err, errCloudflareDecrypt) {
			problem(w, http.StatusConflict, "cloudflare_decrypt_failed", err.Error())
		} else if accountID != "" {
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
