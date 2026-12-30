package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"syscall"
)

const fileLimit = 16 << 20

func openAudit(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_APPEND|os.O_WRONLY|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
}
func readFile(p string) ([]byte, error) {
	f, e := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > fileLimit {
		return nil, errors.New("invalid file size or type")
	}
	b, e := io.ReadAll(io.LimitReader(f, fileLimit+1))
	if len(b) > fileLimit {
		return nil, errors.New("file too large")
	}
	return b, e
}
func readJSON(p string, dst any) error {
	b, e := readFile(p)
	if e != nil {
		return e
	}
	return strictJSON(b, dst)
}
func strictJSON(b []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := checkValue(dec, 0); err != nil {
		return err
	}
	if _, e := dec.Token(); e != io.EOF {
		return errors.New("trailing JSON")
	}
	dec = json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	return dec.Decode(dst)
}
func checkValue(d *json.Decoder, depth int) error {
	if depth > 100 {
		return errors.New("JSON too deep")
	}
	token, e := d.Token()
	if e != nil {
		return e
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	for d.More() {
		if delim == '{' {
			k, e := d.Token()
			if e != nil {
				return e
			}
			name, ok := k.(string)
			name = strings.ToLower(name)
			if !ok || seen[name] {
				return errors.New("duplicate JSON key")
			}
			seen[name] = true
		}
		if e = checkValue(d, depth+1); e != nil {
			return e
		}
	}
	_, e = d.Token()
	return e
}

type stateFile struct {
	path     string
	initial  any
	required string
}

func (a *App) files() map[string]stateFile {
	c := a.cfg
	return map[string]stateFile{
		"keys.json":                {c.KeysFile, keysDocument{[]Key{}}, "keys"},
		"domains.json":             {c.DomainsFile, nil, "domains"},
		"domain_verification.json": {a.path("domain_verification.json"), proofs{map[string]proof{}}, "domains"},
		"domain_health.json":       {c.HealthFile, map[string]any{"results": map[string]any{}}, "results"},
		"key_usage.json":           {c.UsageFile, map[string]usageRow{}, ""},
		"stats.json":               {c.StatsFile, defaultStats(), ""},
		"webhooks.json":            {c.WebhooksFile, webhookDocument{[]Webhook{}}, "webhooks"},
		"webhook_deliveries.json":  {c.WebhookDeliveriesFile, deliveryDocument{[]WebhookDelivery{}}, "deliveries"},
		"send_log.json":            {c.SendLogFile, sendLogDocument{[]SendLogEntry{}}, "log"},
		"history_events.json":      {c.HistoryEventsFile, historyEventsDocument{1, []HistoryEvent{}}, "events"},
		"mailbox_history.json":     {c.MailboxHistoryFile, mailboxHistoryDocument{1, []MailboxHistoryEntry{}}, "entries"},
		"history_settings.json":    {c.HistorySettingsFile, defaultHistorySettings(), ""},
		"history_state.json":       {c.HistoryStateFile, historyState{SchemaVersion: 1}, ""},
		"addresses.json":           {a.path("addresses.json"), registrations{map[string]map[string]bool{}, map[string]bool{}}, "addresses"},
		"revocations.json":         {a.path("revocations.json"), tokens{map[string]claims{}}, "active"},
		"webhook_state.json":       {a.path("webhook_state.json"), emptyQueue(), "pending"},
	}
}
func validateFile(name string, f stateFile, b []byte) error {
	var fields map[string]json.RawMessage
	if e := strictJSON(b, &fields); e != nil || fields == nil {
		return errors.New("invalid JSON document")
	}
	if v, ok := fields["schema_version"]; ok && string(v) != "1" {
		return errors.New("unsupported schema_version")
	}
	if f.required != "" && (fields[f.required] == nil || string(fields[f.required]) == "null") {
		return errors.New("missing " + f.required)
	}
	if name == "domain_health.json" {
		var health struct {
			Results map[string]map[string]any `json:"results"`
		}
		if json.Unmarshal(b, &health) != nil {
			return errors.New("invalid results")
		}
		for domain, h := range health.Results {
			if !validDomain(domain) || h == nil {
				return errors.New("invalid results domain")
			}
			for _, name := range []string{"mx_ok", "valid", "wild_ok"} {
				if v, ok := h[name]; ok {
					if _, ok = v.(bool); !ok {
						return errors.New("invalid health flag")
					}
				}
			}
		}
	}
	if name == "domains.json" {
		for _, k := range []string{"domains", "enabled", "sending"} {
			if raw, ok := fields[k]; ok {
				var domains []string
				if json.Unmarshal(raw, &domains) != nil || domains == nil {
					return errors.New("invalid " + k)
				}
				for _, d := range domains {
					if !validDomain(d) {
						return errors.New("invalid " + k)
					}
				}
			}
		}
		return nil
	}
	if f.initial != nil {
		// Decode into the concrete type of the default, including legacy key conversion.
		dst := reflect.New(reflect.TypeOf(f.initial)).Interface()
		if e := json.Unmarshal(b, dst); e != nil {
			return errors.New("invalid fields: " + f.required)
		}
		switch doc := dst.(type) {
		case *keysDocument:
			ids := map[string]bool{}
			hashes := map[string]bool{}
			for _, k := range doc.Keys {
				if ids[k.ID] || hashes[k.Hash] {
					return errors.New("duplicate id or hash")
				}
				ids[k.ID] = true
				hashes[k.Hash] = true
			}
		case *proofs:
			for d, p := range doc.Domains {
				if !validDomain(d) || !strings.HasPrefix(p.Value, "mailbucket-verification=") || p.Created.IsZero() && p.Verified.IsZero() {
					return errors.New("invalid TXT proof")
				}
			}
		case *registrations:
			if doc.Deleting == nil {
				return errors.New("missing deleting")
			}
			for addr, owners := range doc.Addresses {
				if addr == "" || canonical(addr) != addr || len(owners) == 0 {
					return errors.New("invalid addresses")
				}
			}
		case *tokens:
			for id, c := range doc.Active {
				if id != c.JTI || !c.valid(c.Iat) {
					return errors.New("invalid active token")
				}
			}
		case *webhookDocument:
			ids := map[string]bool{}
			for _, h := range doc.Webhooks {
				if h.ID == "" || ids[h.ID] {
					return errors.New("invalid webhook id")
				}
				ids[h.ID] = true
			}
		case *queueState:
			if !doc.valid() {
				return errors.New("invalid queue")
			}
		}
	}
	return nil
}
func (a *App) adminStateOK(path string) bool {
	names := []string{"keys.json"}
	switch {
	case strings.HasPrefix(path, "/api/domains"):
		names = append(names, "domains.json", "domain_verification.json", "domain_health.json")
	case strings.Contains(path, "/wh") || strings.Contains(path, "/webhooks"):
		names = append(names, "webhooks.json", "webhook_deliveries.json", "webhook_state.json")
	}
	files := a.files()
	for _, n := range names {
		f := files[n]
		b, e := readFile(f.path)
		if e != nil || validateFile(n, f, b) != nil {
			return false
		}
	}
	if strings.HasPrefix(path, "/api/cloudflare") {
		if _, _, err := a.readStoredCloudflareDocument(); err != nil {
			return false
		}
	}
	return true
}
func (a *App) collect() (map[string]json.RawMessage, error) {
	out := map[string]json.RawMessage{}
	for n, f := range a.files() {
		b, e := readFile(f.path)
		if os.IsNotExist(e) && f.initial != nil {
			b, e = json.Marshal(f.initial)
		}
		if e != nil {
			return nil, fmt.Errorf("%s: missing or invalid file", n)
		}
		if e = validateFile(n, f, b); e != nil {
			return nil, fmt.Errorf("%s: %w", n, e)
		}
		if n == "keys.json" {
			var doc keysDocument
			if json.Unmarshal(b, &doc) != nil {
				return nil, errors.New("keys.json: invalid keys")
			}
			b, e = json.Marshal(doc)
			if e != nil {
				return nil, e
			}
		}
		out[n] = b
	}
	var keys keysDocument
	var ledger registrations
	var active tokens
	if json.Unmarshal(out["keys.json"], &keys) != nil || json.Unmarshal(out["addresses.json"], &ledger) != nil || json.Unmarshal(out["revocations.json"], &active) != nil {
		return nil, errors.New("invalid account state")
	}
	known := map[string]bool{"master": true}
	for _, key := range keys.Keys {
		known["key:"+key.ID] = true
	}
	for _, owners := range ledger.Addresses {
		for id, v := range owners {
			if !v || !known[id] {
				return nil, errors.New("addresses.json: unknown keyId")
			}
		}
	}
	for _, c := range active.Active {
		if !ledger.Addresses[c.Address][c.Issuer] {
			return nil, errors.New("revocations.json: unknown issuer or address")
		}
	}
	return out, nil
}
func (a *App) prepareState() error {
	if _, e := os.Lstat(a.path(".commit")); !os.IsNotExist(e) {
		return errors.New("incomplete migration: restore validated snapshot")
	}
	files, e := a.collect()
	if e != nil {
		return e
	}
	raw, err := readFile(a.cfg.KeysFile)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	var legacy struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if len(raw) > 0 && strictJSON(raw, &legacy) != nil {
		return errors.New("invalid keys.json")
	}
	convert := false
	for _, key := range legacy.Keys {
		if key["value"] != nil {
			convert = true
		}
	}
	if convert && a.cfg.RequireMigratedKeys {
		return errors.New("legacy keys.json: stop writes and run -mode migrate")
	}
	for n, f := range a.files() {
		if _, e = os.Lstat(f.path); os.IsNotExist(e) {
			if n == "history_settings.json" {
				continue
			}
			if e = atomicWriteJSON(f.path, files[n], 0600); e != nil {
				return e
			}
		} else if n == "keys.json" {
			if convert {
				if e = atomicWriteJSON(f.path, files[n], 0600); e != nil {
					return e
				}
			}
		}
	}
	return nil
}
