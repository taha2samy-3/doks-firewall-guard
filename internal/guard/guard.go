package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// ControlPlaneFirewall models DigitalOcean's DOKS control plane firewall block.
type ControlPlaneFirewall struct {
	Enabled          bool     `json:"enabled"`
	AllowedAddresses []string `json:"allowed_addresses"`
}

// Cluster holds the subset of DigitalOcean Kubernetes cluster fields we inspect and update.
type Cluster struct {
	ID                   string               `json:"id"`
	Name                 string               `json:"name"`
	ControlPlaneFirewall ControlPlaneFirewall `json:"control_plane_firewall"`
}

type getClusterResponse struct {
	KubernetesCluster Cluster `json:"kubernetes_cluster"`
}

type updateClusterRequest struct {
	Name                 string               `json:"name"`
	ControlPlaneFirewall ControlPlaneFirewall `json:"control_plane_firewall"`
}

// Drift describes the difference between actual and desired control plane firewall state.
type Drift struct {
	ClusterID       string
	ClusterName     string
	PreviousEnabled bool
	PreviousAllowed []string
	DesiredAllowed  []string
	Removed         []string
	Missing         []string
}

func (d Drift) HasDrift() bool {
	return !d.PreviousEnabled || len(d.Removed) > 0 || len(d.Missing) > 0
}

// ComputeDrift compares the actual firewall configuration against desired CIDRs.
func ComputeDrift(cluster Cluster, desiredAllowed []string) (Drift, error) {
	actual, err := NormalizeCIDRs(cluster.ControlPlaneFirewall.AllowedAddresses)
	if err != nil {
		return Drift{}, fmt.Errorf("normalize actual allowed_addresses for cluster %s: %w", cluster.ID, err)
	}

	desired, err := NormalizeCIDRs(desiredAllowed)
	if err != nil {
		return Drift{}, fmt.Errorf("normalize desired allowed_addresses: %w", err)
	}

	var removed, missing []string
	for _, cidr := range actual {
		if !slices.Contains(desired, cidr) {
			removed = append(removed, cidr)
		}
	}
	for _, cidr := range desired {
		if !slices.Contains(actual, cidr) {
			missing = append(missing, cidr)
		}
	}

	return Drift{
		ClusterID:       cluster.ID,
		ClusterName:     cluster.Name,
		PreviousEnabled: cluster.ControlPlaneFirewall.Enabled,
		PreviousAllowed: actual,
		DesiredAllowed:  desired,
		Removed:         removed,
		Missing:         missing,
	}, nil
}

// Runner reconciles DigitalOcean Kubernetes control plane firewalls and notifies Teams on drift.
type Runner struct {
	mu     sync.RWMutex
	cfg    Config
	client *http.Client
	logger *slog.Logger
	now    func() time.Time
	drifts atomic.Uint64
}

// UpdateConfig replaces runtime config (used when reloading Vault secrets).
func (r *Runner) UpdateConfig(cfg Config) {
	r.mu.Lock()
	r.cfg = cfg
	r.client = &http.Client{Timeout: cfg.Timeout}
	r.mu.Unlock()
}

func (r *Runner) snapshotConfig() (Config, *http.Client) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg, r.client
}

// NewRunner constructs a Runner with the provided config and logger.
func NewRunner(cfg Config, logger *slog.Logger) *Runner {
	if logger == nil {
		logger = slog.Default()
	}
	return &Runner{
		cfg:    cfg,
		client: &http.Client{Timeout: cfg.Timeout},
		logger: logger,
		now:    func() time.Time { return time.Now().UTC() },
	}
}

// Run checks every configured cluster, remediates drift unless DryRun is set,
// sends a Teams alert on any drift, and returns an error if any cluster fails.
func (r *Runner) Run(ctx context.Context) error {
	var failures int

	for _, clusterID := range r.cfg.ClusterIDs {
		if err := r.reconcileCluster(ctx, clusterID); err != nil {
			failures++
			r.logger.ErrorContext(ctx, "cluster reconcile failed",
				slog.String("cluster_id", clusterID),
				slog.String("error", err.Error()),
			)
		}
	}

	if failures > 0 {
		return fmt.Errorf("%d of %d clusters failed reconciliation", failures, len(r.cfg.ClusterIDs))
	}
	return nil
}

func (r *Runner) reconcileCluster(ctx context.Context, clusterID string) error {
	cfg, client := r.snapshotConfig()
	cluster, err := r.getCluster(ctx, cfg, client, clusterID)
	if err != nil {
		if cfg.TeamsWebhookURL != "" {
			if alertErr := r.sendTeamsErrorAlert(ctx, cfg, client, clusterID, "", err); alertErr != nil {
				r.logger.ErrorContext(ctx, "failed to send Teams error notification",
					slog.String("cluster_id", clusterID),
					slog.String("error", alertErr.Error()),
				)
			}
		}
		return err
	}

	drift, err := ComputeDrift(cluster, cfg.AllowedCIDRs)
	if err != nil {
		if cfg.TeamsWebhookURL != "" {
			if alertErr := r.sendTeamsErrorAlert(ctx, cfg, client, cluster.ID, cluster.Name, err); alertErr != nil {
				r.logger.ErrorContext(ctx, "failed to send Teams error notification",
					slog.String("cluster_id", cluster.ID),
					slog.String("error", alertErr.Error()),
				)
			}
		}
		return err
	}

	if !drift.HasDrift() {
		r.logger.InfoContext(ctx, "control plane firewall compliant",
			slog.String("cluster_id", cluster.ID),
			slog.String("cluster_name", cluster.Name),
			slog.Any("allowed_addresses", drift.DesiredAllowed),
		)
		if cfg.TeamsWebhookURL != "" && cfg.NotifyOnOK {
			if err := r.sendTeamsOKAlert(ctx, cfg, client, drift); err != nil {
				r.logger.ErrorContext(ctx, "failed to send Teams OK notification",
					slog.String("cluster_id", cluster.ID),
					slog.String("error", err.Error()),
				)
				return fmt.Errorf("notify Teams OK for cluster %s: %w", cluster.ID, err)
			}
		}
		return nil
	}

	r.drifts.Add(1)
	r.logger.WarnContext(ctx, "control plane firewall drift detected",
		slog.String("cluster_id", cluster.ID),
		slog.String("cluster_name", cluster.Name),
		slog.Bool("previous_enabled", drift.PreviousEnabled),
		slog.Any("previous_allowed", drift.PreviousAllowed),
		slog.Any("removed", drift.Removed),
		slog.Any("missing", drift.Missing),
		slog.Any("desired_allowed", drift.DesiredAllowed),
		slog.Bool("dry_run", cfg.DryRun),
	)

	status := "ENFORCED"
	var updateErr error
	if cfg.DryRun {
		status = "DRY-RUN (no change applied)"
	} else if err := r.updateClusterFirewall(ctx, cfg, client, cluster, drift.DesiredAllowed); err != nil {
		status = "ENFORCE FAILED"
		updateErr = err
	}

	if cfg.TeamsWebhookURL != "" {
		if err := r.sendTeamsAlert(ctx, cfg, client, drift, status, updateErr); err != nil {
			r.logger.ErrorContext(ctx, "failed to send Teams notification",
				slog.String("cluster_id", cluster.ID),
				slog.String("error", err.Error()),
			)
			if updateErr == nil {
				return fmt.Errorf("notify Teams for cluster %s: %w", cluster.ID, err)
			}
		}
	}

	if updateErr != nil {
		return updateErr
	}

	r.logger.InfoContext(ctx, "control plane firewall updated",
		slog.String("cluster_id", cluster.ID),
		slog.String("cluster_name", cluster.Name),
		slog.String("status", status),
		slog.Any("allowed_addresses", drift.DesiredAllowed),
	)
	return nil
}

func (r *Runner) getCluster(ctx context.Context, cfg Config, client *http.Client, clusterID string) (Cluster, error) {
	url := fmt.Sprintf("%s/v2/kubernetes/clusters/%s", cfg.DOAPIBaseURL, clusterID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Cluster{}, err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.DOAPIToken)
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return Cluster{}, fmt.Errorf("GET cluster %s: %w", clusterID, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Cluster{}, fmt.Errorf("read GET cluster %s response: %w", clusterID, err)
	}
	if resp.StatusCode != http.StatusOK {
		return Cluster{}, fmt.Errorf("GET cluster %s returned HTTP %d: %s", clusterID, resp.StatusCode, string(body))
	}

	var parsed getClusterResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return Cluster{}, fmt.Errorf("decode GET cluster %s response: %w", clusterID, err)
	}
	if parsed.KubernetesCluster.ID == "" {
		parsed.KubernetesCluster.ID = clusterID
	}
	return parsed.KubernetesCluster, nil
}

func (r *Runner) updateClusterFirewall(ctx context.Context, cfg Config, client *http.Client, cluster Cluster, allowed []string) error {
	payload := updateClusterRequest{
		Name: cluster.Name,
		ControlPlaneFirewall: ControlPlaneFirewall{
			Enabled:          true,
			AllowedAddresses: allowed,
		},
	}

	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	url := fmt.Sprintf("%s/v2/kubernetes/clusters/%s", cfg.DOAPIBaseURL, cluster.ID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(encoded))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.DOAPIToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("PUT cluster %s: %w", cluster.ID, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read PUT cluster %s response: %w", cluster.ID, err)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("PUT cluster %s returned HTTP %d: %s", cluster.ID, resp.StatusCode, string(body))
	}
	return nil
}
