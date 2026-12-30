package app

import (
	"net/http"
	"strings"
	"time"
)

func (a *App) metricsHTTP(w http.ResponseWriter, r *http.Request) {
	if !a.requireMaster(w, r, false) {
		return
	}
	meta, err := a.loadDomainMeta()
	if err != nil {
		unavailable(w)
		return
	}
	allDomains := stringSlice(meta["domains"])
	enabledDomains := allDomains
	if raw, ok := meta["enabled"]; ok {
		enabledDomains = stringSlice(raw)
	}
	activeDomains, healthMap, _ := a.activeDomains()

	led, ledErr := a.ledger()
	if ledErr != nil {
		unavailable(w)
		return
	}
	neverSet := a.neverExpireAddressSet()
	neverCount := 0
	for addr := range led.Addresses {
		if neverSet[addr] {
			neverCount++
		}
	}

	q, qErr := a.readQueue()
	if qErr != nil {
		unavailable(w)
		return
	}

	todayPrefix := a.now().UTC().Format("2006-01-02")
	messagesToday := 0
	a.historyMu.Lock()
	evDoc, evErr := a.loadHistoryEventsLocked()
	a.historyMu.Unlock()
	if evErr == nil {
		for _, ev := range evDoc.Events {
			if ev.Direction != "in" {
				continue
			}
			ts := ev.ObservedAt
			if ts == "" {
				ts = ev.EventAt
			}
			if strings.HasPrefix(ts, todayPrefix) {
				messagesToday++
			}
		}
	}

	var healthDoc map[string]any
	checkedAt := ""
	if readJSON(a.cfg.HealthFile, &healthDoc) == nil {
		checkedAt = text(healthDoc["checked_at"])
	}
	healthyCount := 0
	unhealthyCount := 0
	healthSummary := make(map[string]any, len(allDomains))
	for _, d := range allDomains {
		row := healthMap[d]
		mxOK := boolAny(row["mx_ok"])
		wildOK := boolAny(row["wild_ok"])
		valid := boolAny(row["valid"])
		verified := a.verified(d)
		if mxOK && verified {
			healthyCount++
		} else {
			unhealthyCount++
		}
		healthSummary[d] = map[string]any{
			"valid":    valid,
			"mx_ok":    mxOK,
			"wild_ok":  wildOK,
			"verified": verified,
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"timestamp":              a.now().UTC().Format(time.RFC3339),
			"domains_total":          len(allDomains),
			"domains_enabled":        len(enabledDomains),
			"domains_active":         len(activeDomains),
			"addresses_total":        len(led.Addresses),
			"addresses_never_expire": neverCount,
			"messages_today":         messagesToday,
			"webhook_queue_pending":  len(q.Pending),
			"sse_connections":        a.sseSubscriberCount(),
			"health": map[string]any{
				"checked_at":        checkedAt,
				"healthy_domains":   healthyCount,
				"unhealthy_domains": unhealthyCount,
				"domains":           healthSummary,
			},
		},
	})
}
