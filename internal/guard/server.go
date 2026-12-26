package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// Server runs Runner periodically and serves /healthz, /readyz, and /status.
type Server struct {
	runner   *Runner
	interval time.Duration
	addr     string
	logger   *slog.Logger

	mu         sync.RWMutex
	lastRunAt  time.Time
	lastErr    string
	runsTotal  atomic.Uint64
	driftTotal atomic.Uint64
	ready      atomic.Bool
}

// NewServer constructs a periodic reconciliation HTTP server.
func NewServer(runner *Runner, cfg Config, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	interval := cfg.CheckInterval
	if interval <= 0 {
		interval = DefaultInterval
	}
	addr := cfg.ListenAddr
	if addr == "" {
		addr = DefaultListenAddr
	}
	return &Server{
		runner:   runner,
		interval: interval,
		addr:     addr,
		logger:   logger,
	}
}

// Handler returns the HTTP mux for health/readiness/status endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !s.ready.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"starting"}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"ready"}`))
	})
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.RLock()
		lastRun := s.lastRunAt
		lastErr := s.lastErr
		interval := s.interval
		s.mu.RUnlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"interval":    interval.String(),
			"ready":       s.ready.Load(),
			"runs_total":  s.runsTotal.Load(),
			"drift_total": s.driftTotal.Load(),
			"last_run_at": lastRun,
			"last_error":  lastErr,
		})
	})
	return mux
}

func (s *Server) reloadConfig(ctx context.Context) {
	if s.runner.cfg.VaultConfigFile == "" {
		return
	}
	newCfg, err := LoadConfig()
	if err != nil {
		s.logger.WarnContext(ctx, "failed to reload config from Vault; keeping current config", slog.String("error", err.Error()))
		return
	}

	s.mu.Lock()
	changed := newCfg.CheckInterval != s.interval
	s.interval = newCfg.CheckInterval
	s.mu.Unlock()

	s.runner.UpdateConfig(newCfg)
	if changed {
		s.logger.InfoContext(ctx, "reloaded check interval from Vault", slog.String("interval", newCfg.CheckInterval.String()))
	}
}

func (s *Server) runOnce(ctx context.Context) {
	s.reloadConfig(ctx)

	before := s.runner.drifts.Load()
	err := s.runner.Run(ctx)
	after := s.runner.drifts.Load()

	s.runsTotal.Add(1)
	if after > before {
		s.driftTotal.Add(after - before)
	}

	s.mu.Lock()
	s.lastRunAt = time.Now().UTC()
	if err != nil {
		s.lastErr = err.Error()
	} else {
		s.lastErr = ""
	}
	s.mu.Unlock()

	if err != nil {
		s.logger.ErrorContext(ctx, "periodic reconcile finished with errors", slog.String("error", err.Error()))
	}
	s.ready.Store(true)
}

func (s *Server) currentInterval() time.Duration {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.interval
}

// Start runs the HTTP server and executes reconciliation immediately and then after
// each interval until ctx is cancelled, picking up Vault config changes dynamically.
func (s *Server) Start(ctx context.Context) error {
	httpSrv := &http.Server{
		Addr:              s.addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		s.logger.Info("http server listening", slog.String("addr", s.addr), slog.String("interval", s.currentInterval().String()))
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- fmt.Errorf("http server: %w", err)
		}
		close(errCh)
	}()

	// Initial check right away so drift is caught on boot and /readyz flips promptly.
	s.runOnce(ctx)

	for {
		timer := time.NewTimer(s.currentInterval())
		select {
		case <-ctx.Done():
			timer.Stop()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutdownCtx)
			return nil
		case err, ok := <-errCh:
			timer.Stop()
			if ok && err != nil {
				return err
			}
			return nil
		case <-timer.C:
			s.runOnce(ctx)
		}
	}
}
