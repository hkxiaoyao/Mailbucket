package app

import (
	"bufio"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(n int) { w.status = n; w.ResponseWriter.WriteHeader(n) }
func auditAction(pattern string, b map[string]any) string {
	switch pattern {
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
	case "POST /v1/accounts", "POST /v1/accounts/wildcard":
		return "token.issue"
	case "POST /v1/token":
		return "token.refresh"
	case "POST /v1/token/revoke":
		return "token.revoke"
	case "POST /api/domains/{domain}/verify":
		return "domain.verify"
	case "POST /api/domains/{domain}/challenge":
		return "domain.challenge"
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
	rows := []map[string]string{}
	f, e := os.Open(a.path("audit_events.jsonl"))
	if e == nil {
		defer f.Close()
		q := r.URL.Query()
		scan := bufio.NewScanner(f)
		for scan.Scan() {
			var row map[string]string
			if json.Unmarshal(scan.Bytes(), &row) != nil {
				unavailable(w)
				return
			}
			match := true
			for _, key := range []string{"action", "result", "actorId", "actorType"} {
				if q.Get(key) != "" && row[key] != q.Get(key) {
					match = false
				}
			}
			if match && row["timestamp"] >= q.Get("since") && (q.Get("until") == "" || row["timestamp"] <= q.Get("until")) {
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
