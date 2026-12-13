//go:build windows

package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/aegiswarp/aegiswarp-2/core/internal/config"
	"github.com/aegiswarp/aegiswarp-2/core/internal/dns"
	"github.com/aegiswarp/aegiswarp-2/core/internal/doctor"
	"github.com/aegiswarp/aegiswarp-2/core/internal/fsm"
	"github.com/aegiswarp/aegiswarp-2/core/internal/logging"
	"github.com/aegiswarp/aegiswarp-2/core/internal/router"
)

const (
	DefaultPipeName = `\\.\pipe\AegisWarp2`
	// Exact SDDL DACL from specification: Full Control for SYSTEM & Administrators, Read/Write for Authenticated Users.
	PipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)"
)

// BackendCallbacks groups the daemon operations served over the authenticated Named Pipe.
type BackendCallbacks struct {
	Actor           *fsm.Actor
	Router          *router.SmartRouter
	Logger          *logging.RingLogger
	UpdateNetShield func(ctx context.Context) dns.UpdateResult
	RunDoctor       func(ctx context.Context) doctor.Report
}

// Server serves HTTP/1.1 JSON + Server-Sent Events (/v1/events) over a Windows Named Pipe.
type Server struct {
	pipeName string
	cb       BackendCallbacks
	mu       sync.Mutex
	listener net.Listener
	httpSrv  *http.Server
}

func NewServer(pipeName string, cb BackendCallbacks) *Server {
	if pipeName == "" {
		pipeName = DefaultPipeName
	}
	return &Server{
		pipeName: pipeName,
		cb:       cb,
	}
}

func (s *Server) Start() error {
	ln, err := winio.ListenPipe(s.pipeName, &winio.PipeConfig{
		SecurityDescriptor: PipeSDDL,
		MessageMode:        false,
		InputBufferSize:    65536,
		OutputBufferSize:   65536,
	})
	if err != nil {
		return fmt.Errorf("winio.ListenPipe(%s): %w", s.pipeName, err)
	}

	mux := s.buildMux()
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	s.mu.Lock()
	s.listener = ln
	s.httpSrv = srv
	s.mu.Unlock()

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, winio.ErrPipeListenerClosed) {
			if s.cb.Logger != nil {
				s.cb.Logger.Error("ipc", "pipe HTTP server error: %v", err)
			}
		}
	}()
	return nil
}

func (s *Server) Stop(ctx context.Context) error {
	s.mu.Lock()
	srv := s.httpSrv
	ln := s.listener
	s.httpSrv = nil
	s.listener = nil
	s.mu.Unlock()

	var err error
	if srv != nil {
		err = srv.Shutdown(ctx)
	}
	if ln != nil {
		_ = ln.Close()
	}
	return err
}

func (s *Server) buildMux() *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /v1/status", s.handleStatus)
	mux.HandleFunc("POST /v1/connect", s.handleConnect)
	mux.HandleFunc("POST /v1/disconnect", s.handleDisconnect)
	mux.HandleFunc("POST /v1/mode", s.handleMode)
	mux.HandleFunc("GET /v1/settings", s.handleGetSettings)
	mux.HandleFunc("PUT /v1/settings", s.handlePutSettings)
	mux.HandleFunc("GET /v1/domains", s.handleGetDomains)
	mux.HandleFunc("POST /v1/domains/override", s.handleDomainOverride)
	mux.HandleFunc("DELETE /v1/domains/cache", s.handleDomainCacheWipe)
	mux.HandleFunc("POST /v1/netshield/update", s.handleNetShieldUpdate)
	mux.HandleFunc("GET /v1/logs", s.handleGetLogs)
	mux.HandleFunc("DELETE /v1/logs", s.handleClearLogs)
	mux.HandleFunc("POST /v1/restore-internet", s.handleRestoreInternet)
	mux.HandleFunc("GET /v1/doctor", s.handleDoctor)
	mux.HandleFunc("GET /v1/events", s.handleEventsSSE)

	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.cb.Actor.Status())
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	if err := s.cb.Actor.Connect(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.cb.Actor.Status())
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if err := s.cb.Actor.Disconnect(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.cb.Actor.Status())
}

func (s *Server) handleMode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode config.OperatingMode `json:"mode"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if err := s.cb.Actor.SetMode(body.Mode); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.cb.Actor.Status())
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.cb.Actor.Settings())
}

func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	var next config.Settings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&next); err != nil {
		writeError(w, http.StatusBadRequest, "invalid settings JSON")
		return
	}
	if err := s.cb.Actor.ApplySettings(next); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.cb.Actor.Settings())
}

func (s *Server) handleGetDomains(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if q := r.URL.Query().Get("limit"); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	if s.cb.Router == nil {
		writeJSON(w, http.StatusOK, []router.DomainRecord{})
		return
	}
	writeJSON(w, http.StatusOK, s.cb.Router.ListDomains(limit))
}

func (s *Server) handleDomainOverride(w http.ResponseWriter, r *http.Request) {
	if s.cb.Router == nil {
		writeError(w, http.StatusServiceUnavailable, "router unavailable")
		return
	}
	var body struct {
		Domain string               `json:"domain"`
		Route  router.RouteDecision `json:"route"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid override payload")
		return
	}
	if err := s.cb.Router.SetDomainOverride(body.Domain, body.Route); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"domain": body.Domain,
		"route":  body.Route,
	})
}

func (s *Server) handleDomainCacheWipe(w http.ResponseWriter, r *http.Request) {
	if s.cb.Router != nil {
		if err := s.cb.Router.WipeRouteCache(); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]bool{"wiped": true})
}

func (s *Server) handleNetShieldUpdate(w http.ResponseWriter, r *http.Request) {
	if s.cb.UpdateNetShield == nil {
		writeError(w, http.StatusServiceUnavailable, "netshield updater unavailable")
		return
	}
	res := s.cb.UpdateNetShield(r.Context())
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	limit := 500
	if q := r.URL.Query().Get("limit"); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 && n <= 2000 {
			limit = n
		}
	}
	if s.cb.Logger == nil {
		writeJSON(w, http.StatusOK, []logging.Entry{})
		return
	}
	writeJSON(w, http.StatusOK, s.cb.Logger.Snapshot(limit))
}

func (s *Server) handleClearLogs(w http.ResponseWriter, r *http.Request) {
	if s.cb.Logger != nil {
		s.cb.Logger.Clear()
	}
	writeJSON(w, http.StatusOK, map[string]bool{"cleared": true})
}

func (s *Server) handleRestoreInternet(w http.ResponseWriter, r *http.Request) {
	if err := s.cb.Actor.RestoreInternet(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.cb.Actor.Status())
}

func (s *Server) handleDoctor(w http.ResponseWriter, r *http.Request) {
	if s.cb.RunDoctor == nil {
		writeError(w, http.StatusServiceUnavailable, "doctor unavailable")
		return
	}
	writeJSON(w, http.StatusOK, s.cb.RunDoctor(r.Context()))
}

func (s *Server) handleEventsSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	ch, unsub := s.cb.Actor.Subscribe()
	defer unsub()

	keepAlive := time.NewTicker(15 * time.Second)
	defer keepAlive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case snap := <-ch:
			payload, err := json.Marshal(snap)
			if err != nil {
				continue
			}
			_, _ = fmt.Fprintf(w, "event: status\ndata: %s\n\n", payload)
			flusher.Flush()
		case <-keepAlive.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}
