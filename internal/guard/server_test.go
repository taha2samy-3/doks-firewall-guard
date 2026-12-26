package guard

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestServerEndpointsAndPeriodicLoop(t *testing.T) {
	var gets atomic.Int32
	doSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gets.Add(1)
		_ = json.NewEncoder(w).Encode(getClusterResponse{
			KubernetesCluster: Cluster{
				ID:   "c1",
				Name: "dev",
				ControlPlaneFirewall: ControlPlaneFirewall{
					Enabled:          true,
					AllowedAddresses: []string{"203.0.113.10/32"},
				},
			},
		})
	}))
	defer doSrv.Close()

	cfg := Config{
		DOAPIToken:    "tok",
		DOAPIBaseURL:  doSrv.URL,
		ClusterIDs:    []string{"c1"},
		AllowedCIDRs:  []string{"203.0.113.10/32"},
		CheckInterval: 50 * time.Millisecond,
		ListenAddr:    "127.0.0.1:0",
		Timeout:       5 * time.Second,
	}
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	srv := NewServer(NewRunner(cfg, logger), cfg, logger)

	// Before first run, /healthz is 200 and /readyz is 503.
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("/healthz got %d, want 200", w.Code)
	}
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz before run got %d, want 503", w.Code)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Start(ctx)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for gets.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if gets.Load() < 2 {
		cancel()
		t.Fatalf("expected periodic loop to run at least twice, got %d", gets.Load())
	}

	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if w.Code != http.StatusOK {
		cancel()
		t.Fatalf("/readyz after run got %d, want 200", w.Code)
	}

	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/status", nil))
	if w.Code != http.StatusOK {
		cancel()
		t.Fatalf("/status got %d, want 200", w.Code)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("server shutdown error: %v", err)
	}
}
