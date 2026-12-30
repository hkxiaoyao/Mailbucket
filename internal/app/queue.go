package app

import (
	"encoding/json"
	"errors"
	"time"
)

const received = "message.received"

type task struct {
	ID, Hook, Destination, Address, Message string
	Body                                    []byte
	Attempts                                int
	Next                                    time.Time
}
type queueState struct {
	Pending   map[string]task `json:"pending"`
	Confirmed map[string]bool `json:"confirmed"`
}

func emptyQueue() queueState { return queueState{map[string]task{}, map[string]bool{}} }
func eventKey(hook, addr, id string) string {
	return hashOf(hook + "\x00" + addr + "\x00" + received + "\x00" + id)
}
func (q queueState) valid() bool {
	if q.Pending == nil || q.Confirmed == nil {
		return false
	}
	for key, t := range q.Pending {
		if key != eventKey(t.Hook, t.Address, t.Message) || q.Confirmed[key] || t.Attempts < 0 || !json.Valid(t.Body) || t.ID == "" || canonical(t.Address) == "" {
			return false
		}
	}
	return true
}
func (a *App) readQueue() (queueState, error) {
	var q queueState
	if err := readJSON(a.path("webhook_state.json"), &q); err != nil || !q.valid() {
		return q, errors.New("invalid webhook state")
	}
	return q, nil
}
func (a *App) pendingCount(id string) (int, error) {
	q, e := a.readQueue()
	if e != nil {
		return 0, e
	}
	n := 0
	for _, t := range q.Pending {
		if t.Hook == id {
			n++
		}
	}
	return n, nil
}
func (a *App) saveQueue(q queueState) error {
	if e := a.fault("queue.write"); e != nil {
		return e
	}
	return atomicWriteJSON(a.path("webhook_state.json"), q, 0600)
}
func (a *App) enqueue(q queueState, hooks []Webhook, addr string) error {
	if e := a.fault("mailbox.scan"); e != nil {
		return e
	}
	msgs, e := a.loadMailbox(addr)
	if e != nil {
		return e
	}
	for _, m := range msgs {
		mid := textIDCompat(m["id"])
		a.recordDomainMessageReceived(addr, mid)
		for _, hook := range hooks {
			if !hook.Enabled || !eventEnabled(hook.Events, received) {
				continue
			}
			key := eventKey(hook.ID, addr, mid)
			if _, ok := q.Pending[key]; ok || q.Confirmed[key] {
				continue
			}
			if m["body"] == nil {
				m, e = a.loadDetail(addr, mid)
				if e != nil {
					return e
				}
			}
			detail := a.messageDetail(addr, m)
			fromObj, _ := detail["from"].(map[string]any)
			a.publishMessageEvent(addr, mid, text(detail["subject"]), text(fromObj["address"]), text(detail["verificationCode"]))
			id := randomHex(16)
			payload := map[string]any{"event": received, "deliveryId": id, "timestamp": a.now().UTC(), "source": "local", "messageId": mid, "mailbox": addr, "date": m["date"], "text": truncateRunes(text(detail["text"]), 4000)}
			for _, k := range []string{"from", "to", "subject", "size", "hasAttachments", "verificationCode"} {
				payload[k] = detail[k]
			}
			body, e := json.Marshal(payload)
			if e != nil {
				return e
			}
			q.Pending[key] = task{ID: id, Hook: hook.ID, Destination: hashOf(hook.URL), Address: addr, Message: mid, Body: body}
		}
	}
	return nil
}
func (a *App) runWebhookCycle() error {
	a.cycleMu.Lock()
	defer a.cycleMu.Unlock()
	q, e := a.readQueue()
	if e != nil {
		return e
	}
	var hooks webhookDocument
	if e = readJSON(a.cfg.WebhooksFile, &hooks); e != nil {
		return e
	}
	d, e := a.ledger()
	if e != nil {
		return e
	}
	var result error
	before := len(q.Pending)
	for addr := range d.Addresses {
		if d.Deleting[addr] || !a.allowed(Key{}, addr) {
			continue
		}
		if e = a.enqueue(q, hooks.Webhooks, addr); e != nil {
			result = errors.New("mailbox scan failed")
		}
	}
	if len(q.Pending) != before {
		if e = a.saveQueue(q); e != nil {
			return e
		}
	}
	for _, key := range sortedMapKeys(q.Pending) {
		t := q.Pending[key]
		if t.Next.After(a.now()) {
			continue
		}
		hook, ok := a.findWebhook(t.Hook)
		d, e := a.ledger()
		if e != nil {
			return e
		}
		if !ok || hashOf(hook.URL) != t.Destination || d.Addresses[t.Address] == nil {
			delete(q.Pending, key)
			q.Confirmed[key] = true
			if e = a.saveQueue(q); e != nil {
				return e
			}
			continue
		}
		if !hook.Enabled || !eventEnabled(hook.Events, received) || d.Deleting[t.Address] || !a.allowed(Key{}, t.Address) {
			continue
		}
		if e = a.fault("queue.before_send"); e != nil {
			return e
		}
		audit := func(status string) error {
			return a.audit(authContext{}, "worker", "webhook.delivery", "hook:"+hashOf(t.Hook)[:16], status, "callback", t.ID)
		}
		if e = audit("intent"); e != nil {
			return e
		}
		delivery := a.postBody(hook, received, t.Message, t.ID, t.Body)
		status := "failure"
		if delivery.Success {
			status = "success"
			if e = a.fault("queue.ack"); e != nil {
				return e
			}
			delete(q.Pending, key)
			q.Confirmed[key] = true
		} else {
			t.Attempts++
			t.Next = a.now().Add(min(time.Hour, 5*time.Second<<min(t.Attempts, 10)))
			q.Pending[key] = t
		}
		if e = a.saveQueue(q); e != nil {
			return e
		}
		if e = a.appendDelivery(delivery); e != nil {
			result = e
		}
		if e = audit(status); e != nil {
			result = e
		}
	}
	return result
}
