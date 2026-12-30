package app

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

func normalizeKey(k *Key, data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if raw, ok := fields["value"]; ok {
		var value string
		if json.Unmarshal(raw, &value) != nil || value == "" || fields["hash"] != nil {
			return errors.New("invalid key value")
		}
		k.Hash = hashOf(value)
		k.Algorithm = "sha256"
	}
	_, err := hex.DecodeString(k.Hash)
	if err != nil || len(k.Hash) != 64 || k.Algorithm != "sha256" || k.ID == "" || k.Quota < 0 || k.Version < 0 {
		return errors.New("invalid key hash or id")
	}
	k.Hash = strings.ToLower(k.Hash)
	if k.Version == 0 {
		k.Version = 1
	}
	for _, d := range k.Domains {
		if !validDomain(d) {
			return errors.New("invalid domain")
		}
	}
	return nil
}
func validKeyRequest(b map[string]any) bool {
	for _, k := range []string{"expires_days", "addressQuota"} {
		if v, ok := b[k]; ok {
			n, ok := v.(json.Number)
			i, e := n.Int64()
			if !ok || e != nil || i < 0 || i > 100000 {
				return false
			}
		}
	}
	if v, ok := b["domains"]; ok {
		var list []string
		switch x := v.(type) {
		case string:
			if x != "" {
				list = strings.Split(x, ",")
			}
		case []any:
			list = stringSlice(x)
			if len(x) != len(list) {
				return false
			}
		default:
			return false
		}
		for _, d := range list {
			if !validDomain(strings.ToLower(strings.TrimSpace(d))) {
				return false
			}
		}
	}
	return true
}

type proof struct {
	Value    string    `json:"value"`
	Verified time.Time `json:"verifiedAt,omitempty"`
	Created  time.Time `json:"createdAt,omitempty"`
}
type proofs struct {
	Domains map[string]proof `json:"domains"`
}

func (a *App) proofs() (proofs, error) {
	var p proofs
	e := readJSON(a.path("domain_verification.json"), &p)
	if p.Domains == nil {
		return p, errors.New("missing domains")
	}
	return p, e
}
func (a *App) verified(d string) bool {
	p, e := a.proofs()
	v := p.Domains[d]
	return e == nil && v.Value != "" && !v.Verified.IsZero() && !a.now().After(v.Verified.Add(24*time.Hour+time.Minute))
}

// purgeDomain removes every trace of a deleted domain and its subdomains so
// re-adding the domain cannot resurrect addresses, read state, or queued callbacks.
func (a *App) purgeDomain(d string) error {
	a.cycleMu.Lock()
	defer a.cycleMu.Unlock()
	a.accountMu.Lock()
	led, e := a.ledger()
	if e != nil {
		a.accountMu.Unlock()
		return e
	}
	removed := make([]string, 0)
	for addr := range led.Addresses {
		_, domain, _ := strings.Cut(addr, "@")
		if within(domain, d) {
			delete(led.Addresses, addr)
			delete(led.Deleting, addr)
			removed = append(removed, addr)
		}
	}
	for addr := range led.Deleting {
		_, domain, _ := strings.Cut(addr, "@")
		if within(domain, d) {
			delete(led.Deleting, addr)
		}
	}
	if len(removed) > 0 {
		if e = a.saveAddresses(led); e != nil {
			a.accountMu.Unlock()
			return e
		}
	}
	a.accountMu.Unlock()
	for _, addr := range removed {
		a.mu.Lock()
		delete(a.watched, addr)
		a.mu.Unlock()
		a.clearSeen(addr, "")
	}
	q, e := a.readQueue()
	if e != nil {
		return e
	}
	changed := false
	for key, job := range q.Pending {
		_, domain, _ := strings.Cut(job.Address, "@")
		if within(domain, d) {
			delete(q.Pending, key)
			q.Confirmed[key] = true
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return a.saveQueue(q)
}
func (a *App) invalidateDomain(d string, remove bool) error {
	a.accountMu.Lock()
	defer a.accountMu.Unlock()
	t, e := a.tokenState()
	if e != nil {
		return e
	}
	for id, c := range t.Active {
		_, domain, _ := strings.Cut(c.Address, "@")
		if within(domain, d) {
			delete(t.Active, id)
		}
	}
	if e = a.saveTokens(t); e != nil {
		return e
	}
	if remove {
		p, e := a.proofs()
		if e != nil {
			return e
		}
		for name := range p.Domains {
			if within(name, d) {
				delete(p.Domains, name)
			}
		}
		return atomicWriteJSON(a.path("domain_verification.json"), p, 0600)
	}
	return nil
}
func (a *App) verifyDomain(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	meta, e := a.loadDomainMeta()
	if e != nil {
		unavailable(w)
		return
	}
	if !containsString(stringSlice(meta["domains"]), domain) {
		deny(w, 404)
		return
	}
	if strings.HasSuffix(r.Pattern, "/challenge") {
		p, e := a.proofs()
		if e != nil || a.fault("random") != nil || a.invalidateDomain(domain, false) != nil {
			unavailable(w)
			return
		}
		value := "mailbucket-verification=" + randomHex(24)
		p.Domains[domain] = proof{Value: value, Created: a.now()}
		if atomicWriteJSON(a.path("domain_verification.json"), p, 0600) != nil {
			unavailable(w)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "data": map[string]string{"name": "_mailbucket." + domain, "value": value}})
		return
	}
	status := a.verifyTXT(domain)
	if status != 200 {
		deny(w, status)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
func (a *App) verifyTXT(d string) int {
	p, e := a.proofs()
	if e != nil {
		return 503
	}
	v := p.Domains[d]
	if v.Value == "" || v.Verified.IsZero() && !a.now().Before(v.Created.Add(24*time.Hour)) {
		return 400
	}
	txt, e := a.txt("_mailbucket." + d)
	if e != nil {
		return 503
	}
	status := 200
	if !containsString(txt, v.Value) {
		if !v.Verified.IsZero() {
			if a.invalidateDomain(d, false) != nil {
				return 503
			}
			v = proof{}
			delete(p.Domains, d)
		}
		status = 400
	} else {
		v.Verified = a.now().UTC()
		p.Domains[d] = v
	}
	if atomicWriteJSON(a.path("domain_verification.json"), p, 0600) != nil {
		return 503
	}
	return status
}
func (a *App) renewProofs() {
	a.adminMu.Lock()
	defer a.adminMu.Unlock()
	p, e := a.proofs()
	if e != nil {
		return
	}
	for d, v := range p.Domains {
		if !v.Verified.IsZero() {
			a.verifyTXT(d)
		}
	}
}
