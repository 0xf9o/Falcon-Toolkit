package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/falcon-toolkit/falcon/internal/engine"
	"github.com/falcon-toolkit/falcon/internal/storage"
)

func TestAPIRoutesAndSSE(t *testing.T) {
	tmpDir := t.TempDir()
	wm := storage.NewWorkspaceManager(filepath.Join(tmpDir, "workspaces"))
	_, db, err := wm.OpenOrCreate("default")
	if err != nil {
		t.Fatalf("open default workspace: %v", err)
	}
	defer db.Close()

	bus := engine.NewEventBus()
	defer bus.Close()
	guard := engine.NewScopeGuard(false)
	guard.SetEventBus(bus)
	graph := engine.NewAttackGraph()
	graph.SetEventBus(bus)

	srv := NewServer(Config{BindAddr: "127.0.0.1:0"}, db, wm, guard, graph, bus)

	// 1. /api/v1/status
	req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from /api/v1/status, got %d", w.Code)
	}
	var statusResp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &statusResp)
	if statusResp["status"] != "healthy" || statusResp["version"] != "v4.0.0" {
		t.Fatalf("unexpected status response: %+v", statusResp)
	}

	// 2. /api/v1/targets POST & GET
	targetPayload := []byte(`{"ip": "10.0.0.1", "hostname": "gw01.local", "tags": "jump"}`)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/targets", bytes.NewBuffer(targetPayload))
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created from POST /api/v1/targets, got %d", w.Code)
	}

	// 3. /api/v1/simulate POST
	simPayload := []byte(`{"mode": "compromise", "ip": "10.0.0.1"}`)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/simulate", bytes.NewBuffer(simPayload))
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from POST /api/v1/simulate, got %d (%s)", w.Code, w.Body.String())
	}

	// 4. /api/v1/diff GET (list baselines)
	req = httptest.NewRequest(http.MethodGet, "/api/v1/diff", nil)
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from GET /api/v1/diff, got %d", w.Code)
	}

	// 5. /api/v1/workspaces GET & POST
	req = httptest.NewRequest(http.MethodGet, "/api/v1/workspaces", nil)
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from GET /api/v1/workspaces, got %d", w.Code)
	}

	// 6. /api/v1/events SSE real-time stream
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	sseReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/events", nil)
	resp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("SSE connect failed: %v", err)
	}
	defer resp.Body.Close()

	// Publish an event after subscription is established
	go func() {
		time.Sleep(50 * time.Millisecond)
		bus.Publish(engine.Event{
			Type:    engine.EventTargetDiscovered,
			Target:  "10.0.0.9",
			Message: "sse-test-target",
		})
	}()

	reader := bufio.NewReader(resp.Body)
	foundEvent := false
	for i := 0; i < 10; i++ {
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		if strings.Contains(line, "sse-test-target") {
			foundEvent = true
			break
		}
	}
	if !foundEvent {
		t.Fatalf("expected SSE stream to deliver published EventBus event")
	}
}
