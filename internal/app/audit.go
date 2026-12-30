package app

import (
	"bufio"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const auditReadLimit = 64 << 20

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(n int) { w.status = n; w.ResponseWriter.WriteHeader(n) }
func auditAction(pattern string, b map[string]any) string {
	switch pattern {
	case "POST /v1/me/webhooks/{wid}/test", "POST /api/wh/{wid}/test":
		// The handlers audit the real delivery outcome with its deliveryId.
		return ""
	case "POST /auth", "GET /auth":
		return "login"
	case "POST /logout":
		return "logout"
	case "POST /api/keys":
		return "key.create"
	case "PUT /api/keys/{kid}":
		if boolValue(b["reset"]) {
			return "key.reset"
		}
		return "key.update"
	case "DELETE /api/keys/{kid}":
		return "key.delete"
	case "POST /v1/accounts", "POST /v1/accounts/wildcard", "POST /v1/accounts/batch":
		return "token.issue"
	case "POST /v1/token":
		return "token.refresh"
	case "POST /v1/token/revoke":
		return "token.revoke"
	case "POST /api/domains":
		return "domain.add"
	case "POST /api/cloudflare/accounts":
		return "cloudflare.create"
	case "PUT /api/cloudflare/accounts/{id}":
		return "cloudflare.update"
	case "DELETE /api/cloudflare/accounts/{id}":
		return "cloudflare.delete"
	case "POST /api/cloudflare/accounts/{id}/test":
		return "cloudflare.test"
	case "POST /api/cloudflare/rekey":
		return "cloudflare.rekey"
	case "PUT /api/backup/settings":
		return "backup.settings"
	case "POST /api/backup/run":
		return "backup.run"
	case "POST /api/domains/{domain}/verify":
		return "domain.verify"
	case "POST /api/domains/{domain}/challenge":
		return "domain.challenge"
	case "PUT /api/domains/platforms":
		return "domain.platforms"
	case "PUT /api/domains/{domain}":
		return "domain.toggle"
	case "DELETE /api/domains/{domain}":
		return "domain.delete"
	case "GET /v1/sources/{mid}", "GET /api/audit/recent/message/raw":
		return "source.read"
	case "DELETE /v1/messages/{mid}", "DELETE /v1/messages":
		return "message.delete"
	case "DELETE /v1/accounts/{aid}":
		return "account.delete"
	case "GET /api/history/export":
		return "history.export"
	case "POST /api/history/cleanup":
		return "history.cleanup"
	case "POST /send":
		return "send"
	}
	if !strings.HasPrefix(pattern, "GET ") {
		if strings.Contains(pattern, "/webhooks") || strings.Contains(pattern, "/api/wh") {
			return "webhook.update"
		}
		return "state.update"
	}
	return ""
}
func (a *App) requestAudit(r *http.Request, action, result string, status int) error {
	return a.audit(a.authenticate(r), a.clientIP(r), action, r.Pattern, result, "http_"+strconv.Itoa(status), "")
}
func (a *App) audit(c authContext, src, action, target, result, reason, id string) (err error) {
	a.auditMu.Lock()
	defer a.auditMu.Unlock()
	defer func() {
		if err != nil {
			log.Print("security audit write failed")
		}
	}()
	stage := "audit.result"
	if result == "intent" {
		stage = "audit.intent"
	}
	if e := a.fault(stage); e != nil {
		return e
	}
	actor := c.actor()
	kind, _, _ := strings.Cut(actor, ":")
	row := map[string]string{"id": randomHex(16), "timestamp": a.now().UTC().Format(time.RFC3339Nano), "source": src, "actorType": kind, "actorId": hashOf(actor)[:20], "action": action, "target": target, "result": result, "reason": reason}
	if id != "" {
		row["deliveryId"] = id
	}
	f, e := openAudit(a.path("audit_events.jsonl"))
	if e != nil {
		return e
	}
	defer f.Close()
	if e = f.Chmod(0600); e != nil {
		return e
	}
	if e = json.NewEncoder(f).Encode(row); e != nil {
		return e
	}
	return f.Sync()
}
func (a *App) auditEvents(w http.ResponseWriter, r *http.Request) {
	a.auditMu.Lock()
	defer a.auditMu.Unlock()
	q := r.URL.Query()
	parse := func(name string) (time.Time, bool) {
		raw := q.Get(name)
		if raw == "" {
			return time.Time{}, true
		}
		t, e := time.Parse(time.RFC3339Nano, raw)
		return t, e == nil
	}
	since, ok := parse("since")
	if !ok {
		problem(w, 400, "bad_request", "invalid since")
		return
	}
	until, ok := parse("until")
	if !ok {
		problem(w, 400, "bad_request", "invalid until")
		return
	}
	rows := []map[string]string{}
	f, e := os.OpenFile(a.path("audit_events.jsonl"), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e == nil {
		defer f.Close()
		st, e := f.Stat()
		if e != nil || !st.Mode().IsRegular() {
			unavailable(w)
			return
		}
		var skipped int64
		if st.Size() > auditReadLimit {
			skipped = st.Size() - auditReadLimit
			if _, e = f.Seek(skipped, io.SeekStart); e != nil {
				unavailable(w)
				return
			}
		}
		scan := bufio.NewScanner(io.LimitReader(f, auditReadLimit))
		if skipped > 0 {
			// Drop the record cut by the bounded tail read.
			scan.Scan()
		}
		for scan.Scan() {
			var row map[string]string
			if json.Unmarshal(scan.Bytes(), &row) != nil {
				unavailable(w)
				return
			}
			stamp, e := time.Parse(time.RFC3339Nano, row["timestamp"])
			if e != nil {
				unavailable(w)
				return
			}
			match := true
			for _, key := range []string{"action", "result", "actorId", "actorType"} {
				if q.Get(key) != "" && row[key] != q.Get(key) {
					match = false
				}
			}
			if match && (since.IsZero() || !stamp.Before(since)) && (until.IsZero() || !stamp.After(until)) {
				rows = append(rows, row)
				if len(rows) > 500 {
					rows = rows[1:]
				}
			}
		}
		if scan.Err() != nil {
			unavailable(w)
			return
		}
	} else if !os.IsNotExist(e) {
		unavailable(w)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"items": rows}})
}
