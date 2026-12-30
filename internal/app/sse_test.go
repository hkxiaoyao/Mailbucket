package app_test

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

type sseFrame struct {
	ID    string
	Event string
	Data  string
	Raw   string
}

func openSSE(t *testing.T, srv *httptest.Server, path, apiKey, bearer, lastID string) (*http.Response, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if lastID != "" {
		req.Header.Set("Last-Event-ID", lastID)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	return resp, cancel
}

func readSSELoop(resp *http.Response) <-chan sseFrame {
	ch := make(chan sseFrame, 64)
	go func() {
		defer close(ch)
		sc := bufio.NewScanner(resp.Body)
		var cur sseFrame
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, ":") {
				ch <- sseFrame{Raw: line}
				continue
			}
			if line == "" {
				if cur.Event != "" || cur.Data != "" || cur.ID != "" {
					ch <- cur
					cur = sseFrame{}
				}
				continue
			}
			switch {
			case strings.HasPrefix(line, "id: "):
				cur.ID = strings.TrimPrefix(line, "id: ")
			case strings.HasPrefix(line, "event: "):
				cur.Event = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				cur.Data = strings.TrimPrefix(line, "data: ")
			}
		}
	}()
	return ch
}

func waitSSEEvent(t *testing.T, ch <-chan sseFrame, wantEvent string, timeout time.Duration) sseFrame {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case f, ok := <-ch:
			if !ok {
				t.Fatalf("SSE stream closed waiting for %q", wantEvent)
			}
			if wantEvent == ":keepalive" && strings.Contains(f.Raw, "keepalive") {
				return f
			}
			if wantEvent != ":keepalive" && f.Event == wantEvent {
				return f
			}
		case <-timer.C:
			t.Fatalf("timeout waiting for SSE %q", wantEvent)
		}
	}
}

func TestSSEPermissionIsolationHeartbeatReplayAndConnLimit(t *testing.T) {
	t.Setenv("MAILGO_RATE_READ", "100")
	f := newFixture(t)
	f.application.SetSSEConfigForTest(2, 40*time.Millisecond)
	t.Cleanup(func() { _ = f.application.Close() })

	srv := httptest.NewServer(f.handler)
	t.Cleanup(srv.Close)

	tmpA := f.token(t, boxA) // sam@example.com

	// 1. Auth & cross-scope rejection.
	f.expect(t, http.MethodGet, "/v1/events", "", "", http.StatusUnauthorized)
	f.expect(t, http.MethodGet, "/v1/events?address="+boxB, tmpA, "", http.StatusForbidden) // temp token cannot subscribe to boxB
	f.expect(t, http.MethodGet, "/v1/events?address="+boxA, childKey, "", http.StatusForbidden)

	// 2. Permission isolation: open temp token stream (boxA) and child key stream (example.net scope).
	respTemp, cancelTemp := openSSE(t, srv, "/v1/events", "", tmpA, "")
	defer func() { cancelTemp(); _ = respTemp.Body.Close() }()
	if respTemp.StatusCode != http.StatusOK || !strings.Contains(respTemp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("temp SSE status=%d ct=%q", respTemp.StatusCode, respTemp.Header.Get("Content-Type"))
	}
	chTemp := readSSELoop(respTemp)

	respChild, cancelChild := openSSE(t, srv, "/v1/events", childKey, "", "")
	defer func() { cancelChild(); _ = respChild.Body.Close() }()
	if respChild.StatusCode != http.StatusOK {
		t.Fatalf("child SSE status=%d", respChild.StatusCode)
	}
	chChild := readSSELoop(respChild)

	// 3. Connection limit (maxConns = 2): 3rd concurrent SSE connection must be rejected with 429!
	respOver, cancelOver := openSSE(t, srv, "/v1/events", masterKey, "", "")
	if respOver.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 3rd SSE connection, got %d", respOver.StatusCode)
	}
	cancelOver()
	_ = respOver.Body.Close()

	// 4. Heartbeat arrives.
	waitSSEEvent(t, chTemp, ":keepalive", time.Second)

	// 5. Publish events for boxB (example.net) and boxA (example.com).
	idB := f.application.PublishSSEMessageForTest(boxB, "m1", "Code for net 7788", "noreply@net.org", "7788")
	idA := f.application.PublishSSEMessageForTest(boxA, "m2", "Code for com 4455", "noreply@com.org", "4455")

	// Temp token (boxA) MUST receive boxA event and NEVER boxB.
	evTemp := waitSSEEvent(t, chTemp, "message.received", time.Second)
	var payloadTemp map[string]any
	if err := json.Unmarshal([]byte(evTemp.Data), &payloadTemp); err != nil {
		t.Fatal(err)
	}
	if payloadTemp["address"] != boxA || payloadTemp["message_id"] != "m2" || payloadTemp["code"] != "4455" || payloadTemp["subject"] != "Code for com 4455" {
		t.Fatalf("temp SSE got wrong event: %#v", payloadTemp)
	}

	// Child key (example.net) MUST receive boxB event and NEVER boxA.
	evChild := waitSSEEvent(t, chChild, "message.received", time.Second)
	var payloadChild map[string]any
	if err := json.Unmarshal([]byte(evChild.Data), &payloadChild); err != nil {
		t.Fatal(err)
	}
	if payloadChild["address"] != boxB || payloadChild["message_id"] != "m1" || payloadChild["code"] != "7788" {
		t.Fatalf("child SSE got wrong event: %#v", payloadChild)
	}

	// Close temp & child streams so connection slots free up.
	cancelTemp()
	_ = respTemp.Body.Close()
	cancelChild()
	_ = respChild.Body.Close()
	time.Sleep(40 * time.Millisecond)

	// 6. Last-Event-ID replay: publish another event while disconnected, then reconnect master & child with Last-Event-ID=idB.
	idA2 := f.application.PublishSSEMessageForTest(boxA, "m3", "Missed com 9900", "noreply@com.org", "9900")
	idB2 := f.application.PublishSSEMessageForTest(boxB, "m4", "Missed net 1234", "noreply@net.org", "1234")
	_ = idA

	// Master reconnecting with Last-Event-ID=idB receives idA, idA2, and idB2.
	respMaster, cancelMaster := openSSE(t, srv, "/v1/events", masterKey, "", strconv.FormatUint(idB, 10))
	defer func() { cancelMaster(); _ = respMaster.Body.Close() }()
	if respMaster.StatusCode != http.StatusOK {
		t.Fatalf("master reconnect status=%d", respMaster.StatusCode)
	}
	chMaster := readSSELoop(respMaster)
	gotIDs := map[string]bool{}
	for range 3 {
		ev := waitSSEEvent(t, chMaster, "message.received", time.Second)
		gotIDs[ev.ID] = true
	}
	if !gotIDs[strconv.FormatUint(idA, 10)] || !gotIDs[strconv.FormatUint(idA2, 10)] || !gotIDs[strconv.FormatUint(idB2, 10)] {
		t.Fatalf("master replay missed expected IDs: got=%#v want %d,%d,%d", gotIDs, idA, idA2, idB2)
	}

	// Child key reconnecting with Last-Event-ID=idB must ONLY get idB2 (NOT idA or idA2!).
	respChild2, cancelChild2 := openSSE(t, srv, "/v1/events", childKey, "", strconv.FormatUint(idB, 10))
	defer func() { cancelChild2(); _ = respChild2.Body.Close() }()
	chChild2 := readSSELoop(respChild2)
	evReplayChild := waitSSEEvent(t, chChild2, "message.received", time.Second)
	if evReplayChild.ID != strconv.FormatUint(idB2, 10) {
		t.Fatalf("child replay leaked wrong event ID=%s want=%d (data=%s)", evReplayChild.ID, idB2, evReplayChild.Data)
	}

	// 7. Slow consumer drop policy: publishing 60 events while consumer isn't reading must not block!
	done := make(chan struct{})
	go func() {
		for i := range 60 {
			f.application.PublishSSEMessageForTest(boxB, "flood-"+strconv.Itoa(i), "flood", "f@x.org", "")
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("slow consumer blocked SSE publisher")
	}
}
