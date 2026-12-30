package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultSSEMaxConns   = 64
	defaultSSEHeartbeat  = 25 * time.Second
	sseHistoryCapacity   = 200
	sseSubscriberBufSize = 32
	sseSeenCacheLimit    = 10000
)

// SSEEvent represents one Server-Sent Event broadcast to authorized listeners.
type SSEEvent struct {
	ID        uint64 `json:"id"`
	Event     string `json:"event"`
	Address   string `json:"address"`
	MessageID string `json:"message_id"`
	Subject   string `json:"subject"`
	From      string `json:"from,omitempty"`
	Code      string `json:"code,omitempty"`
	Timestamp string `json:"timestamp"`
}

type sseSubscriber struct {
	ch         chan SSEEvent
	filterAddr string
	dropped    uint64
}

type sseHub struct {
	mu        sync.Mutex
	nextID    uint64
	history   []SSEEvent
	seen      map[string]struct{}
	subs      map[*sseSubscriber]struct{}
	maxConns  int
	heartbeat time.Duration
}

func newSSEHub() *sseHub {
	return &sseHub{
		history:   make([]SSEEvent, 0, sseHistoryCapacity),
		seen:      make(map[string]struct{}),
		subs:      make(map[*sseSubscriber]struct{}),
		maxConns:  defaultSSEMaxConns,
		heartbeat: defaultSSEHeartbeat,
	}
}

// SetSSEConfigForTest tunes SSE connection limit and heartbeat interval in tests.
func (a *App) SetSSEConfigForTest(maxConns int, heartbeat time.Duration) {
	a.sse.mu.Lock()
	defer a.sse.mu.Unlock()
	if maxConns > 0 {
		a.sse.maxConns = maxConns
	}
	if heartbeat > 0 {
		a.sse.heartbeat = heartbeat
	}
}

// PublishSSEMessageForTest emits a message.received SSE event directly in tests.
func (a *App) PublishSSEMessageForTest(address, messageID, subject, from, code string) uint64 {
	return a.publishMessageEvent(address, messageID, subject, from, code)
}

func (a *App) sseSubscriberCount() int {
	a.sse.mu.Lock()
	defer a.sse.mu.Unlock()
	return len(a.sse.subs)
}

func (a *App) sseWatchedAddresses() []string {
	set := map[string]struct{}{}
	a.mu.RLock()
	for addr := range a.watched {
		set[addr] = struct{}{}
	}
	a.mu.RUnlock()
	a.sse.mu.Lock()
	for sub := range a.sse.subs {
		if sub.filterAddr != "" {
			set[sub.filterAddr] = struct{}{}
		}
	}
	a.sse.mu.Unlock()
	return sortedStrings(set)
}

func (a *App) publishMessageEvent(address, messageID, subject, from, code string) uint64 {
	address = canonical(address)
	if address == "" || messageID == "" {
		return 0
	}
	dedupeKey := address + "\x00" + messageID
	a.sse.mu.Lock()
	defer a.sse.mu.Unlock()
	if _, dup := a.sse.seen[dedupeKey]; dup {
		return 0
	}
	if len(a.sse.seen) >= sseSeenCacheLimit {
		a.sse.seen = make(map[string]struct{})
	}
	a.sse.seen[dedupeKey] = struct{}{}
	a.sse.nextID++
	ev := SSEEvent{
		ID:        a.sse.nextID,
		Event:     received,
		Address:   address,
		MessageID: messageID,
		Subject:   subject,
		From:      from,
		Code:      code,
		Timestamp: a.now().UTC().Format(time.RFC3339),
	}
	if len(a.sse.history) >= sseHistoryCapacity {
		copy(a.sse.history, a.sse.history[1:])
		a.sse.history[len(a.sse.history)-1] = ev
	} else {
		a.sse.history = append(a.sse.history, ev)
	}
	for sub := range a.sse.subs {
		if sub.filterAddr != "" && sub.filterAddr != ev.Address {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
			// Slow consumer policy: evict oldest buffered item without blocking publisher.
			sub.dropped++
			select {
			case <-sub.ch:
			default:
			}
			select {
			case sub.ch <- ev:
			default:
			}
		}
	}
	return ev.ID
}

func (a *App) pollSSEMailboxes() {
	for _, addr := range a.sseWatchedAddresses() {
		if !a.allowed(Key{}, addr) {
			continue
		}
		msgs, err := a.loadMailbox(addr)
		if err != nil {
			continue
		}
		for _, m := range msgs {
			mid := textIDCompat(m["id"])
			if mid == "" {
				continue
			}
			a.recordDomainMessageReceived(addr, mid)
			dedupeKey := addr + "\x00" + mid
			a.sse.mu.Lock()
			_, already := a.sse.seen[dedupeKey]
			a.sse.mu.Unlock()
			if already {
				continue
			}
			detailMsg := m
			if detailMsg["body"] == nil {
				if loaded, loadErr := a.loadDetail(addr, mid); loadErr == nil {
					detailMsg = loaded
				}
			}
			detail := a.messageDetail(addr, detailMsg)
			fromObj, _ := detail["from"].(map[string]any)
			a.publishMessageEvent(addr, mid, text(detail["subject"]), text(fromObj["address"]), text(detail["verificationCode"]))
		}
	}
}

func (a *App) sseEventAllowed(ctx authContext, filterAddr, eventAddr string) bool {
	if filterAddr != "" && eventAddr != filterAddr {
		return false
	}
	if ctx.master {
		return true
	}
	if ctx.mode == authTemp {
		return eventAddr == ctx.address
	}
	if ctx.mode == authKey {
		return a.allowed(ctx.item, eventAddr)
	}
	return false
}

func writeSSEFrame(w http.ResponseWriter, flusher http.Flusher, ev SSEEvent) error {
	payload, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.ID, ev.Event, payload); err != nil {
		return err
	}
	flusher.Flush()
	return nil
}

func (a *App) v1Events(w http.ResponseWriter, r *http.Request) {
	ctx := a.authenticate(r)
	if ctx.mode == authNone {
		v1Error(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	filterAddr := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("address")))
	if filterAddr != "" {
		if canonical(filterAddr) == "" {
			deny(w, http.StatusBadRequest)
			return
		}
		if ctx.mode == authTemp && filterAddr != ctx.address {
			v1Error(w, http.StatusForbidden, "forbidden", "forbidden")
			return
		}
		if ctx.mode == authKey && !ctx.master && !a.allowed(ctx.item, filterAddr) {
			v1Error(w, http.StatusForbidden, "forbidden", "forbidden")
			return
		}
	} else if ctx.mode == authTemp {
		filterAddr = ctx.address
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		problem(w, http.StatusInternalServerError, "streaming_unsupported", "streaming unsupported")
		return
	}

	var lastID uint64
	if rawLast := strings.TrimSpace(r.Header.Get("Last-Event-ID")); rawLast != "" {
		if parsed, err := strconv.ParseUint(rawLast, 10, 64); err == nil {
			lastID = parsed
		}
	} else if rawQ := strings.TrimSpace(r.URL.Query().Get("last_event_id")); rawQ != "" {
		if parsed, err := strconv.ParseUint(rawQ, 10, 64); err == nil {
			lastID = parsed
		}
	}

	sub := &sseSubscriber{
		ch:         make(chan SSEEvent, sseSubscriberBufSize),
		filterAddr: filterAddr,
	}

	a.sse.mu.Lock()
	if len(a.sse.subs) >= a.sse.maxConns {
		a.sse.mu.Unlock()
		w.Header().Set("Retry-After", "5")
		problem(w, http.StatusTooManyRequests, "too_many_connections", "SSE connection limit reached")
		return
	}
	a.sse.subs[sub] = struct{}{}
	heartbeat := a.sse.heartbeat
	var replay []SSEEvent
	if lastID > 0 {
		for _, ev := range a.sse.history {
			if ev.ID > lastID {
				replay = append(replay, ev)
			}
		}
	}
	a.sse.mu.Unlock()

	defer func() {
		a.sse.mu.Lock()
		delete(a.sse.subs, sub)
		a.sse.mu.Unlock()
	}()

	// Clear net/http Server.WriteTimeout so long-lived SSE streams stay open.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	var lastSent uint64
	for _, ev := range replay {
		if !a.sseEventAllowed(ctx, filterAddr, ev.Address) {
			continue
		}
		if err := writeSSEFrame(w, flusher, ev); err != nil {
			return
		}
		lastSent = ev.ID
	}

	ticker := time.NewTicker(heartbeat)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-a.stopCh:
			return
		case ev := <-sub.ch:
			if ev.ID <= lastSent || !a.sseEventAllowed(ctx, filterAddr, ev.Address) {
				continue
			}
			if err := writeSSEFrame(w, flusher, ev); err != nil {
				return
			}
			lastSent = ev.ID
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
