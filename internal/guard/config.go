package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultAPIBaseURL      = "https://api.digitalocean.com"
	DefaultAllowedCIDR     = "165.245.248.14/32"
	DefaultTimeout         = 30 * time.Second
	DefaultInterval        = 2 * time.Minute
	DefaultListenAddr      = ":8080"
	DefaultVaultConfigFile = "/vault/secrets/config.json"
)

// Config holds runtime configuration for doks-firewall-guard.
type Config struct {
	DOAPIToken        string
	DOAPIBaseURL      string
	ClusterIDs        []string
	AllowedCIDRs      []string
	TeamsWebhookURL   string
	TeamsMentionEmail string
	TeamsMentionName  string
	NotifyOnOK        bool
	DryRun            bool
	Timeout           time.Duration
	CheckInterval     time.Duration
	ListenAddr        string
	Once              bool
	VaultConfigFile   string
}

// LoadConfig reads configuration from Vault JSON (default /vault/secrets/config.json)
// and environment variables. Vault JSON values take precedence when present so
// settings such as CHECK_INTERVAL, ALLOWED_CIDRS, and secrets can be managed in Vault
// and reloaded dynamically without restarting the pod.
func LoadConfig() (Config, error) {
	vaultPath := strings.TrimSpace(os.Getenv("VAULT_CONFIG_FILE"))
	if vaultPath == "" {
		vaultPath = DefaultVaultConfigFile
	}

	vaultMap, err := readVaultConfig(vaultPath)
	if err != nil {
		return Config{}, err
	}

	get := func(key string) string {
		if v, ok := vaultMap[key]; ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		return strings.TrimSpace(os.Getenv(key))
	}

	token := get("DO_API_TOKEN")
	if token == "" {
		if tok, err := readFileTrimmed(strings.TrimSpace(os.Getenv("DO_API_TOKEN_FILE"))); err != nil {
			return Config{}, err
		} else {
			token = tok
		}
	}
	if token == "" {
		return Config{}, fmt.Errorf("DO_API_TOKEN is required (via Vault %s, env, or DO_API_TOKEN_FILE)", vaultPath)
	}

	teamsURL := get("TEAMS_WEBHOOK_URL")
	if teamsURL == "" {
		if u, err := readFileTrimmed(strings.TrimSpace(os.Getenv("TEAMS_WEBHOOK_URL_FILE"))); err != nil {
			return Config{}, err
		} else {
			teamsURL = u
		}
	}

	mentionEmail := get("TEAMS_MENTION_EMAIL")
	mentionName := get("TEAMS_MENTION_NAME")
	if mentionName == "" && mentionEmail != "" {
		mentionName = mentionEmail
	}

	baseURL := strings.TrimRight(get("DO_API_BASE_URL"), "/")
	if baseURL == "" {
		baseURL = DefaultAPIBaseURL
	}

	clusterIDs := splitCSV(get("CLUSTER_IDS"))
	if len(clusterIDs) == 0 {
		return Config{}, fmt.Errorf("CLUSTER_IDS is required (comma-separated DigitalOcean Kubernetes cluster UUIDs)")
	}

	rawCIDRs := get("ALLOWED_CIDRS")
	if rawCIDRs == "" {
		rawCIDRs = DefaultAllowedCIDR
	}
	allowedCIDRs, err := NormalizeCIDRs(splitCSV(rawCIDRs))
	if err != nil {
		return Config{}, fmt.Errorf("invalid ALLOWED_CIDRS: %w", err)
	}
	if len(allowedCIDRs) == 0 {
		return Config{}, fmt.Errorf("ALLOWED_CIDRS must contain at least one IPv4/CIDR address")
	}

	notifyOnOK := true
	if raw := get("NOTIFY_ON_OK"); raw != "" {
		notifyOnOK, err = strconv.ParseBool(raw)
		if err != nil {
			return Config{}, fmt.Errorf("invalid NOTIFY_ON_OK value %q: %w", raw, err)
		}
	}

	dryRun := false
	if raw := get("DRY_RUN"); raw != "" {
		dryRun, err = strconv.ParseBool(raw)
		if err != nil {
			return Config{}, fmt.Errorf("invalid DRY_RUN value %q: %w", raw, err)
		}
	}

	timeout := DefaultTimeout
	if raw := get("TIMEOUT"); raw != "" {
		timeout, err = time.ParseDuration(raw)
		if err != nil {
			return Config{}, fmt.Errorf("invalid TIMEOUT value %q: %w", raw, err)
		}
	}

	interval := DefaultInterval
	if raw := get("CHECK_INTERVAL"); raw != "" {
		interval, err = time.ParseDuration(raw)
		if err != nil {
			return Config{}, fmt.Errorf("invalid CHECK_INTERVAL value %q: %w", raw, err)
		}
		if interval <= 0 {
			return Config{}, fmt.Errorf("CHECK_INTERVAL must be positive, got %s", interval)
		}
	}

	listenAddr := get("LISTEN_ADDR")
	if listenAddr == "" {
		listenAddr = DefaultListenAddr
	}

	once := false
	if raw := get("ONCE"); raw != "" {
		once, err = strconv.ParseBool(raw)
		if err != nil {
			return Config{}, fmt.Errorf("invalid ONCE value %q: %w", raw, err)
		}
	}

	return Config{
		DOAPIToken:        token,
		DOAPIBaseURL:      baseURL,
		ClusterIDs:        clusterIDs,
		AllowedCIDRs:      allowedCIDRs,
		TeamsWebhookURL:   teamsURL,
		TeamsMentionEmail: mentionEmail,
		TeamsMentionName:  mentionName,
		NotifyOnOK:        notifyOnOK,
		DryRun:            dryRun,
		Timeout:           timeout,
		CheckInterval:     interval,
		ListenAddr:        listenAddr,
		Once:              once,
		VaultConfigFile:   vaultPath,
	}, nil
}

func readVaultConfig(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]string{}, nil
		}
		return nil, fmt.Errorf("read Vault config file %s: %w", path, err)
	}

	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse Vault config file %s: %w", path, err)
	}

	out := make(map[string]string, len(raw))
	for k, v := range raw {
		if v == nil {
			continue
		}
		out[strings.TrimSpace(k)] = fmt.Sprint(v)
	}
	return out, nil
}

func readFileTrimmed(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	return strings.TrimSpace(string(data)), nil
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// NormalizeCIDRs canonicalizes bare IP addresses and CIDRs, deduplicates, and sorts them.
func NormalizeCIDRs(values []string) ([]string, error) {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))

	for _, raw := range values {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}

		var canonical string
		if strings.Contains(v, "/") {
			prefix, err := netip.ParsePrefix(v)
			if err != nil {
				return nil, fmt.Errorf("parse CIDR %q: %w", v, err)
			}
			canonical = prefix.Masked().String()
		} else {
			addr, err := netip.ParseAddr(v)
			if err != nil {
				return nil, fmt.Errorf("parse IP %q: %w", v, err)
			}
			canonical = netip.PrefixFrom(addr, addr.BitLen()).String()
		}

		if _, exists := seen[canonical]; !exists {
			seen[canonical] = struct{}{}
			out = append(out, canonical)
		}
	}

	sort.Strings(out)
	return out, nil
}
