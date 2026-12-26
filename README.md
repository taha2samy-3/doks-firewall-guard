# doks-firewall-guard

Continuous Go server that periodically checks DigitalOcean Kubernetes (DOKS) `control_plane_firewall` rules on one or more clusters, enforces that only the configured IP/CIDR allowlist (`165.245.248.14/32` by default) is permitted, and sends a Microsoft Teams Adaptive Card (with optional `@mention`) whenever drift or an error is detected (and optionally without `@mention` when compliant).

## HTTP endpoints

- `GET /healthz` — liveness probe (`{"status":"ok"}`)
- `GET /readyz` — readiness probe (`503` until the first check completes, then `200`)
- `GET /status` — last check timestamp, check interval, run count, drift count, and last error (no secrets)

## Configuration (Vault JSON + env vars)

By default the server reads `/vault/secrets/config.json` (override path with `VAULT_CONFIG_FILE`) on startup and reloads it before each check loop. Values in Vault JSON take precedence over environment variables, so `CHECK_INTERVAL`, `ALLOWED_CIDRS`, `DRY_RUN`, tokens, and Teams mention settings can be changed in Vault without restarting the pod.

| Key | Required | Default | Description |
|---|---|---|---|
| `DO_API_TOKEN` | Yes | — | DigitalOcean API token with `kubernetes:read` and `kubernetes:update` |
| `CLUSTER_IDS` | Yes | — | Comma-separated DOKS cluster UUIDs |
| `ALLOWED_CIDRS` | No | `165.245.248.14/32` | Comma-separated allowed IPv4/CIDR entries |
| `CHECK_INTERVAL` | No | `2m` | Interval between reconciliation loops |
| `TEAMS_WEBHOOK_URL` | No | — | Microsoft Teams Workflows webhook URL |
| `TEAMS_MENTION_EMAIL` | No | — | Comma-separated email(s) to `@mention` on drift or error alerts |
| `TEAMS_MENTION_NAME` | No | email | Comma-separated display name(s) inside `<at>...</at>` mentions (defaults to each email) |
| `NOTIFY_ON_OK` | No | `true` | Send Teams heartbeat without `@mention` when compliant |
| `DRY_RUN` | No | `false` | Detect and alert without sending `PUT` |
| `ONCE` | No | `false` | Run a single check and exit |
| `LISTEN_ADDR` | No | `:8080` | HTTP bind address for health/status endpoints |
| `DO_API_BASE_URL` | No | `https://api.digitalocean.com` | Override DO API base URL |
| `TIMEOUT` | No | `30s` | Per-request HTTP timeout |
