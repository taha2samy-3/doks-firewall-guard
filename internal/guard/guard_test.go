package guard

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNormalizeCIDRs(t *testing.T) {
	got, err := NormalizeCIDRs([]string{"203.0.113.10", " 203.0.113.10/32 ", "198.51.100.20/32"})
	if err != nil {
		t.Fatalf("NormalizeCIDRs error: %v", err)
	}
	want := []string{"198.51.100.20/32", "203.0.113.10/32"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %v, want %v", got, want)
	}

	if _, err := NormalizeCIDRs([]string{"not-an-ip"}); err == nil {
		t.Fatal("expected error for invalid IP")
	}
}

func TestLoadConfigFromFiles(t *testing.T) {
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "do-token")
	if err := os.WriteFile(tokFile, []byte("secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	teamsFile := filepath.Join(dir, "teams-url")
	if err := os.WriteFile(teamsFile, []byte("https://example.invalid/webhook\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("DO_API_TOKEN", "")
	t.Setenv("DO_API_TOKEN_FILE", tokFile)
	t.Setenv("TEAMS_WEBHOOK_URL", "")
	t.Setenv("TEAMS_WEBHOOK_URL_FILE", teamsFile)
	t.Setenv("CLUSTER_IDS", "cluster-a, cluster-b")
	t.Setenv("ALLOWED_CIDRS", "203.0.113.10")
	t.Setenv("TEAMS_MENTION_EMAIL", "alice@example.com")
	t.Setenv("TEAMS_MENTION_NAME", "Alice Smith")
	t.Setenv("VAULT_CONFIG_FILE", filepath.Join(dir, "missing.json"))
	t.Setenv("DRY_RUN", "true")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig error: %v", err)
	}
	if cfg.DOAPIToken != "secret-token" || cfg.TeamsWebhookURL != "https://example.invalid/webhook" {
		t.Fatalf("unexpected secrets loaded")
	}
	if cfg.TeamsMentionEmail != "alice@example.com" || cfg.TeamsMentionName != "Alice Smith" {
		t.Fatalf("unexpected mention config: %+v", cfg)
	}
	if !cfg.DryRun || len(cfg.ClusterIDs) != 2 || len(cfg.AllowedCIDRs) != 1 || cfg.AllowedCIDRs[0] != "203.0.113.10/32" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestLoadConfigFromVaultJSON(t *testing.T) {
	dir := t.TempDir()
	vaultFile := filepath.Join(dir, "config.json")
	raw := `{"DO_API_TOKEN":"vault-tok","TEAMS_WEBHOOK_URL":"https://teams.invalid/hook","TEAMS_MENTION_EMAIL":"alice@example.com","TEAMS_MENTION_NAME":"Alice Smith","CLUSTER_IDS":"c1,c2","ALLOWED_CIDRS":"203.0.113.10","CHECK_INTERVAL":"2m","DRY_RUN":"false"}`
	if err := os.WriteFile(vaultFile, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("VAULT_CONFIG_FILE", vaultFile)
	t.Setenv("CHECK_INTERVAL", "10m")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig error: %v", err)
	}
	if cfg.DOAPIToken != "vault-tok" || cfg.CheckInterval != 2*time.Minute || cfg.TeamsMentionEmail != "alice@example.com" {
		t.Fatalf("Vault JSON did not take precedence: %+v", cfg)
	}
}

func TestRunnerCompliantSendsOKWithoutMention(t *testing.T) {
	var putCount, teamsCount int
	var gotTeams teamsMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/kubernetes/clusters/c1":
			_ = json.NewEncoder(w).Encode(getClusterResponse{
				KubernetesCluster: Cluster{
					ID:   "c1",
					Name: "prod",
					ControlPlaneFirewall: ControlPlaneFirewall{
						Enabled:          true,
						AllowedAddresses: []string{"203.0.113.10/32"},
					},
				},
			})
		case r.Method == http.MethodPut:
			putCount++
			w.WriteHeader(http.StatusAccepted)
		case r.URL.Path == "/teams":
			teamsCount++
			if err := json.NewDecoder(r.Body).Decode(&gotTeams); err != nil {
				t.Errorf("decode Teams payload: %v", err)
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	runner := NewRunner(Config{
		DOAPIToken:        "tok",
		DOAPIBaseURL:      srv.URL,
		ClusterIDs:        []string{"c1"},
		AllowedCIDRs:      []string{"203.0.113.10/32"},
		TeamsWebhookURL:   srv.URL + "/teams",
		TeamsMentionEmail: "alice@example.com",
		TeamsMentionName:  "Alice Smith",
		NotifyOnOK:        true,
		Timeout:           5 * time.Second,
	}, slog.New(slog.NewJSONHandler(io.Discard, nil)))

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if putCount != 0 || teamsCount != 1 {
		t.Fatalf("expected no PUT and 1 OK Teams alert, got put=%d teams=%d", putCount, teamsCount)
	}
	if gotTeams.Attachments[0].Content.MSTeams != nil {
		t.Fatalf("expected NO mention on OK alert, got: %+v", gotTeams.Attachments[0].Content.MSTeams)
	}
}

func TestRunnerConnectionErrorSendsAlertWithMention(t *testing.T) {
	var teamsCount int
	var gotTeams teamsMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/teams" {
			teamsCount++
			_ = json.NewDecoder(r.Body).Decode(&gotTeams)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`upstream down`))
	}))
	defer srv.Close()

	runner := NewRunner(Config{
		DOAPIToken:        "tok",
		DOAPIBaseURL:      srv.URL,
		ClusterIDs:        []string{"c1"},
		AllowedCIDRs:      []string{"203.0.113.10/32"},
		TeamsWebhookURL:   srv.URL + "/teams",
		TeamsMentionEmail: "alice@example.com",
		TeamsMentionName:  "Alice Smith",
		NotifyOnOK:        true,
		Timeout:           5 * time.Second,
	}, slog.New(slog.NewJSONHandler(io.Discard, nil)))

	if err := runner.Run(context.Background()); err == nil {
		t.Fatal("expected error when GET fails")
	}
	if teamsCount != 1 {
		t.Fatalf("expected 1 error Teams alert, got %d", teamsCount)
	}
	if gotTeams.Attachments[0].Content.MSTeams == nil || len(gotTeams.Attachments[0].Content.MSTeams.Entities) != 1 {
		t.Fatalf("expected mention on connection error alert, got: %+v", gotTeams.Attachments[0].Content.MSTeams)
	}
}

func TestRunnerCompliantSilentWhenNotifyOnOKFalse(t *testing.T) {
	var putCount, teamsCount int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/kubernetes/clusters/c1":
			_ = json.NewEncoder(w).Encode(getClusterResponse{
				KubernetesCluster: Cluster{
					ID:   "c1",
					Name: "prod",
					ControlPlaneFirewall: ControlPlaneFirewall{
						Enabled:          true,
						AllowedAddresses: []string{"203.0.113.10/32"},
					},
				},
			})
		case r.Method == http.MethodPut:
			putCount++
			w.WriteHeader(http.StatusAccepted)
		case r.URL.Path == "/teams":
			teamsCount++
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	runner := NewRunner(Config{
		DOAPIToken:      "tok",
		DOAPIBaseURL:    srv.URL,
		ClusterIDs:      []string{"c1"},
		AllowedCIDRs:    []string{"203.0.113.10/32"},
		TeamsWebhookURL: srv.URL + "/teams",
		NotifyOnOK:      false,
		Timeout:         5 * time.Second,
	}, slog.New(slog.NewJSONHandler(io.Discard, nil)))

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if putCount != 0 || teamsCount != 0 {
		t.Fatalf("expected no PUT and no Teams alert, got put=%d teams=%d", putCount, teamsCount)
	}
}

func TestRunnerEnforcesDriftAndNotifiesTeams(t *testing.T) {
	var gotPut updateClusterRequest
	var gotTeams teamsMessage
	var putCount, teamsCount int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v2/kubernetes/clusters/dev-id":
			if r.Header.Get("Authorization") != "Bearer tok" {
				t.Errorf("missing auth header")
			}
			_ = json.NewEncoder(w).Encode(getClusterResponse{
				KubernetesCluster: Cluster{
					ID:   "dev-id",
					Name: "dev",
					ControlPlaneFirewall: ControlPlaneFirewall{
						Enabled:          false,
						AllowedAddresses: []string{"198.51.100.20/32", "192.0.2.30/32"},
					},
				},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/v2/kubernetes/clusters/dev-id":
			putCount++
			if err := json.NewDecoder(r.Body).Decode(&gotPut); err != nil {
				t.Errorf("decode PUT: %v", err)
			}
			w.WriteHeader(http.StatusAccepted)
		case r.Method == http.MethodPost && r.URL.Path == "/teams":
			teamsCount++
			if err := json.NewDecoder(r.Body).Decode(&gotTeams); err != nil {
				t.Errorf("decode Teams payload: %v", err)
			}
			w.WriteHeader(http.StatusAccepted)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	runner := NewRunner(Config{
		DOAPIToken:        "tok",
		DOAPIBaseURL:      srv.URL,
		ClusterIDs:        []string{"dev-id"},
		AllowedCIDRs:      []string{"203.0.113.10/32"},
		TeamsWebhookURL:   srv.URL + "/teams",
		TeamsMentionEmail: "alice@example.com, bob@example.com, carol@example.com, alice@example.com",
		TeamsMentionName:  "Alice Smith",
		Timeout:           5 * time.Second,
	}, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	runner.now = func() time.Time { return time.Date(2026, 12, 26, 20, 30, 0, 0, time.UTC) }

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if putCount != 1 || teamsCount != 1 {
		t.Fatalf("got put=%d teams=%d, want 1 and 1", putCount, teamsCount)
	}
	if gotPut.Name != "dev" || !gotPut.ControlPlaneFirewall.Enabled || len(gotPut.ControlPlaneFirewall.AllowedAddresses) != 1 || gotPut.ControlPlaneFirewall.AllowedAddresses[0] != "203.0.113.10/32" {
		t.Fatalf("unexpected PUT body: %+v", gotPut)
	}
	if gotTeams.Type != "message" || len(gotTeams.Attachments) != 1 || gotTeams.Attachments[0].Content.Type != "AdaptiveCard" {
		t.Fatalf("unexpected Teams card: %+v", gotTeams)
	}
	ms := gotTeams.Attachments[0].Content.MSTeams
	wantIDs := []string{"alice@example.com", "bob@example.com", "carol@example.com"}
	wantNames := []string{"Alice Smith", "bob@example.com", "carol@example.com"}
	if ms == nil || len(ms.Entities) != len(wantIDs) {
		t.Fatalf("expected %d deduplicated Teams mention entities, got: %+v", len(wantIDs), ms)
	}
	for i := range wantIDs {
		if ms.Entities[i].Mentioned.ID != wantIDs[i] || ms.Entities[i].Mentioned.Name != wantNames[i] {
			t.Fatalf("entity %d mismatch: got %+v, want id=%s name=%s", i, ms.Entities[i].Mentioned, wantIDs[i], wantNames[i])
		}
	}
}

func TestRunnerDryRunSkipsPutButNotifies(t *testing.T) {
	var putCount, teamsCount int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(getClusterResponse{
				KubernetesCluster: Cluster{
					ID:   "p1",
					Name: "prod",
					ControlPlaneFirewall: ControlPlaneFirewall{
						Enabled:          true,
						AllowedAddresses: []string{"198.51.100.20/32", "203.0.113.10/32"},
					},
				},
			})
		case r.Method == http.MethodPut:
			putCount++
			w.WriteHeader(http.StatusAccepted)
		case r.URL.Path == "/teams":
			teamsCount++
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	runner := NewRunner(Config{
		DOAPIToken:      "tok",
		DOAPIBaseURL:    srv.URL,
		ClusterIDs:      []string{"p1"},
		AllowedCIDRs:    []string{"203.0.113.10/32"},
		TeamsWebhookURL: srv.URL + "/teams",
		DryRun:          true,
		Timeout:         5 * time.Second,
	}, slog.New(slog.NewJSONHandler(io.Discard, nil)))

	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if putCount != 0 || teamsCount != 1 {
		t.Fatalf("got put=%d teams=%d, want 0 and 1", putCount, teamsCount)
	}
}

func TestRunnerReportsPutFailureAndNotifies(t *testing.T) {
	var teamsCount int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(getClusterResponse{
				KubernetesCluster: Cluster{
					ID:   "p1",
					Name: "prod",
					ControlPlaneFirewall: ControlPlaneFirewall{
						Enabled:          true,
						AllowedAddresses: []string{"198.51.100.20/32"},
					},
				},
			})
		case r.Method == http.MethodPut:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"forbidden"}`))
		case r.URL.Path == "/teams":
			teamsCount++
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	runner := NewRunner(Config{
		DOAPIToken:      "tok",
		DOAPIBaseURL:    srv.URL,
		ClusterIDs:      []string{"p1"},
		AllowedCIDRs:    []string{"203.0.113.10/32"},
		TeamsWebhookURL: srv.URL + "/teams",
		Timeout:         5 * time.Second,
	}, slog.New(slog.NewJSONHandler(io.Discard, nil)))

	if err := runner.Run(context.Background()); err == nil {
		t.Fatal("expected error when PUT fails")
	}
	if teamsCount != 1 {
		t.Fatalf("expected failure Teams alert, got %d", teamsCount)
	}
}
