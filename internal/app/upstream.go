package app

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var errMissing = errors.New("message not found")
var errUpstream = errors.New("invalid upstream response")
var messageIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_-][a-zA-Z0-9._-]{0,255}$`)

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
func (a *App) upstream(method, path string, limit int64) ([]byte, error) {
	req, err := http.NewRequest(method, strings.TrimRight(a.cfg.InbucketURL, "/")+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return nil, errMissing
	}
	if resp.StatusCode != 200 && !(method == "DELETE" && resp.StatusCode == 204) {
		return nil, errUpstream
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errUpstream
	}
	return b, nil
}
func upstreamError(w http.ResponseWriter, err error) {
	var timeout interface{ Timeout() bool }
	switch {
	case errors.Is(err, errMissing):
		v1Error(w, 404, "message not found", "not_found")
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		v1Error(w, 504, "upstream timeout", "timeout")
	default:
		v1Error(w, 502, "invalid upstream response", "upstream_error")
	}
}
func mailPath(address string) string { return "/api/v1/mailbox/" + url.PathEscape(address) }
func validMessage(m ibMessage, address string) bool {
	if v, ok := m["mailbox"]; ok && canonical(text(v)) != address {
		return false
	}
	return m["id"] != nil && messageIDPattern.MatchString(textIDCompat(m["id"]))
}
func (a *App) loadMailbox(address string) ([]ibMessage, error) {
	raw, err := a.upstream("GET", mailPath(address), 16<<20)
	if err != nil {
		return nil, err
	}
	var items []ibMessage
	if strictJSON(raw, &items) != nil {
		return nil, errUpstream
	}
	for _, m := range items {
		if !validMessage(m, address) {
			return nil, errUpstream
		}
	}
	return items, nil
}
func (a *App) fetchMailbox(w http.ResponseWriter, address string) ([]ibMessage, bool) {
	items, err := a.loadMailbox(address)
	if err != nil {
		upstreamError(w, err)
		return nil, false
	}
	return items, true
}
func (a *App) loadDetail(address, id string) (ibMessage, error) {
	raw, err := a.upstream("GET", mailPath(address)+"/"+url.PathEscape(id), 16<<20)
	if err != nil {
		return nil, err
	}
	var m ibMessage
	if strictJSON(raw, &m) != nil || !validMessage(m, address) || textIDCompat(m["id"]) != id {
		return nil, errUpstream
	}
	return m, nil
}
func (a *App) deleteUpstream(address, id string) error {
	path := mailPath(address)
	if id != "" {
		path += "/" + url.PathEscape(id)
	}
	_, err := a.upstream("DELETE", path, 1<<20)
	return err
}
func (a *App) clearSeen(address, id string) {
	a.seenMu.Lock()
	defer a.seenMu.Unlock()
	if id == "" {
		delete(a.seen, address)
	} else {
		delete(a.seen[address], id)
	}
}
