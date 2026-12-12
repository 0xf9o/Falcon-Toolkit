package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/falcon-toolkit/falcon/internal/engine"
	"github.com/falcon-toolkit/falcon/internal/storage"
)

// Server implements the headless REST + SSE streaming API daemon for Falcon ToolKit.
type Server struct {
	mu        sync.RWMutex
	db        *storage.DB
	wm        *storage.WorkspaceManager
	guard     *engine.ScopeGuard
	graph     *engine.AttackGraph
	bus       *engine.EventBus
	httpSrv   *http.Server
	addr      string
	startTime time.Time
}

// Config specifies daemon configuration.
type Config struct {
	BindAddr string // e.g. "127.0.0.1:8080"
}

// NewServer initializes the REST + SSE API server.
func NewServer(cfg Config, db *storage.DB, wm *storage.WorkspaceManager, guard *engine.ScopeGuard, graph *engine.AttackGraph, bus *engine.EventBus) *Server {
	if cfg.BindAddr == "" {
		cfg.BindAddr = "127.0.0.1:8080"
	}
	if bus == nil {
		bus = engine.NewEventBus()
	}

	s := &Server{
		db:        db,
		wm:        wm,
		guard:     guard,
		graph:     graph,
		bus:       bus,
		addr:      cfg.BindAddr,
		startTime: time.Now().UTC(),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/status", s.handleStatus)
	mux.HandleFunc("/api/v1/events", s.handleEvents)
	mux.HandleFunc("/api/v1/targets", s.handleTargets)
	mux.HandleFunc("/api/v1/matrix", s.handleMatrix)
	mux.HandleFunc("/api/v1/graph", s.handleGraph)
	mux.HandleFunc("/api/v1/graph/path", s.handleGraphPath)
	mux.HandleFunc("/api/v1/simulate", s.handleSimulate)
	mux.HandleFunc("/api/v1/diff", s.handleDiff)
	mux.HandleFunc("/api/v1/scope", s.handleScope)
	mux.HandleFunc("/api/v1/workspaces", s.handleWorkspaces)

	s.httpSrv = &http.Server{
		Addr:        cfg.BindAddr,
		Handler:     loggingMiddleware(corsMiddleware(mux)),
		ReadTimeout: 10 * time.Second,
		// WriteTimeout is intentionally 0 so SSE streams remain open cleanly.
	}

	return s
}

// Handler returns the configured HTTP handler (useful for tests).
func (s *Server) Handler() http.Handler {
	return s.httpSrv.Handler
}

// Start launches the HTTP server listening on the configured address.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("api listen error on %s: %w", s.addr, err)
	}
	return s.httpSrv.Serve(ln)
}

// Shutdown gracefully terminates the HTTP daemon.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpSrv.Shutdown(ctx)
}

// Addr returns the configured binding address.
func (s *Server) Addr() string {
	return s.addr
}

func (s *Server) currentDB() *storage.DB {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.db
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	db := s.currentDB()
	targets, _ := db.ListTargets()
	obs, _ := db.ListObservations()
	inc, exc := s.guard.Summary()
	wsName := "default"
	if s.wm != nil {
		wsName = s.wm.Active()
	}

	resp := map[string]interface{}{
		"status":         "healthy",
		"version":        "v4.0.0",
		"workspace":      wsName,
		"uptime_seconds": time.Since(s.startTime).Seconds(),
		"db_path":        db.Path(),
		"targets_count":  len(targets),
		"matrix_count":   len(obs),
		"scope_includes": inc,
		"scope_excludes": exc,
		"sse_clients":    s.bus.SubscriberCount(),
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	subID, ch := s.bus.Subscribe(64)
	defer s.bus.Unsubscribe(subID)

	// Send initial connection heartbeat so SSE clients transition to open state immediately.
	fmt.Fprintf(w, ": connected\n\n")
	flusher.Flush()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, open := <-ch:
			if !open {
				return
			}
			payload, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, payload)
			flusher.Flush()
		}
	}
}

func (s *Server) handleTargets(w http.ResponseWriter, r *http.Request) {
	db := s.currentDB()
	switch r.Method {
	case http.MethodGet:
		targets, err := db.ListTargets()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"count":   len(targets),
			"targets": targets,
		})

	case http.MethodPost:
		var req struct {
			IP       string `json:"ip"`
			Hostname string `json:"hostname"`
			Tags     string `json:"tags"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.IP == "" {
			http.Error(w, "Invalid target payload: 'ip' is required", http.StatusBadRequest)
			return
		}

		if err := s.guard.CheckAllowed(req.IP); err != nil {
			http.Error(w, fmt.Sprintf("Target rejected by scope guard: %v", err), http.StatusForbidden)
			return
		}

		if err := db.AddTarget(req.IP, req.Hostname, req.Tags); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.bus.Publish(engine.Event{
			Type:    engine.EventTargetDiscovered,
			Target:  req.IP,
			Message: fmt.Sprintf("Target registered via API: %s", req.IP),
		})
		writeJSON(w, http.StatusCreated, map[string]string{"status": "target added", "ip": req.IP})

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleMatrix(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	obs, err := s.currentDB().ListObservations()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"count":        len(obs),
		"observations": obs,
	})
}

func (s *Server) handleGraph(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	_ = s.graph.BuildFromStorage(s.currentDB())
	nodes, edges := s.graph.Snapshot()
	chokes := s.graph.ListChokePoints()

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"node_count":   len(nodes),
		"edge_count":   len(edges),
		"choke_points": chokes,
		"nodes":        nodes,
		"edges":        edges,
	})
}

func (s *Server) handleGraphPath(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	source := r.URL.Query().Get("source")
	target := r.URL.Query().Get("target")
	if source == "" || target == "" {
		http.Error(w, "Query parameters 'source' and 'target' are required", http.StatusBadRequest)
		return
	}

	_ = s.graph.BuildFromStorage(s.currentDB())
	path, err := s.graph.DijkstraShortestPath(source, target)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}

	writeJSON(w, http.StatusOK, path)
}

func (s *Server) handleSimulate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Mode    string `json:"mode"` // "compromise" or "block"
		IP      string `json:"ip"`
		SrcCIDR string `json:"src_cidr"`
		DstCIDR string `json:"dst_cidr"`
		Port    int    `json:"port"`
		Proto   string `json:"proto"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON payload", http.StatusBadRequest)
		return
	}

	_ = s.graph.BuildFromStorage(s.currentDB())

	switch strings.ToLower(strings.TrimSpace(req.Mode)) {
	case "compromise", "":
		if req.IP == "" {
			http.Error(w, "'ip' is required for compromise simulation", http.StatusBadRequest)
			return
		}
		res, err := s.graph.SimulateCompromise(req.IP)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, res)

	case "block":
		if req.SrcCIDR == "" || req.DstCIDR == "" {
			http.Error(w, "'src_cidr' and 'dst_cidr' are required for block simulation", http.StatusBadRequest)
			return
		}
		res, err := s.graph.SimulateBlock(engine.BlockRuleSpec{
			SrcCIDR: req.SrcCIDR,
			DstCIDR: req.DstCIDR,
			Port:    req.Port,
			Proto:   req.Proto,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, res)

	default:
		http.Error(w, "Unsupported simulation mode (use 'compromise' or 'block')", http.StatusBadRequest)
	}
}

func (s *Server) handleDiff(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	baseline := r.URL.Query().Get("baseline")
	if baseline == "" {
		baselines, err := s.currentDB().ListBaselines()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"baselines": baselines,
		})
		return
	}

	rep, err := engine.DiffBaseline(s.currentDB(), s.bus, baseline)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleScope(w http.ResponseWriter, r *http.Request) {
	db := s.currentDB()
	switch r.Method {
	case http.MethodGet:
		rules, err := db.ListScope()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"count": len(rules),
			"rules": rules,
		})

	case http.MethodPost:
		var req struct {
			Pattern  string `json:"pattern"`
			RuleType string `json:"rule_type"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Pattern == "" {
			http.Error(w, "Invalid payload: 'pattern' is required", http.StatusBadRequest)
			return
		}

		if err := s.guard.AddRule(req.Pattern, req.RuleType); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = db.AddScope(req.Pattern, req.RuleType)

		writeJSON(w, http.StatusCreated, map[string]string{"status": "scope rule added", "pattern": req.Pattern})

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleWorkspaces(w http.ResponseWriter, r *http.Request) {
	if s.wm == nil {
		http.Error(w, "Workspace manager not configured", http.StatusNotImplemented)
		return
	}

	switch r.Method {
	case http.MethodGet:
		list, err := s.wm.List()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"active":     s.wm.Active(),
			"workspaces": list,
		})

	case http.MethodPost:
		var req struct {
			Action string `json:"action"` // "create" | "use" | "delete"
			Name   string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
			http.Error(w, "Invalid payload: 'name' is required", http.StatusBadRequest)
			return
		}
		switch strings.ToLower(req.Action) {
		case "create", "":
			info, err := s.wm.Create(req.Name)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			writeJSON(w, http.StatusCreated, info)
		case "use":
			info, newDB, err := s.wm.Use(req.Name)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			s.mu.Lock()
			if s.db != nil {
				_ = s.db.Close()
			}
			s.db = newDB
			_ = s.guard.LoadFromDB(newDB)
			_ = s.graph.BuildFromStorage(newDB)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, info)
		case "delete":
			if err := s.wm.Delete(req.Name); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"status": "workspace deleted", "name": req.Name})
		default:
			http.Error(w, "Invalid action (use 'create', 'use', or 'delete')", http.StatusBadRequest)
		}

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func writeJSON(w http.ResponseWriter, code int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(payload)
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		_ = strings.Join([]string{r.Method, r.URL.Path, time.Since(start).String()}, " ")
	})
}
