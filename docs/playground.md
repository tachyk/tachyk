# Browser Playground (`tachyk playground serve`)

`tachyk playground serve` runs a small HTTP server that gives each visitor an ephemeral, isolated Kubernetes sandbox backed by a real [`tachyk cell`](cells.md). The server embeds a dependency-free split-pane interactive web UI (guided scenario pane on the left, live terminal / YAML editor / cluster resource tabs on the right) and exposes a JSON API used by that UI. The public deployment is available at [play.tachyk.dev](https://play.tachyk.dev).

## Quick Start

```bash
# Start the playground on loopback (default 127.0.0.1:8787)
tachyk playground serve

# Open the UI
xdg-open http://127.0.0.1:8787/
```

Opening the page automatically provisions a dedicated Cell for the session in well under a second and connects **Terminal 1** to it. Click any command block in the left guide to execute it directly in the terminal, or type commands interactively.

## How It Works

- **One Cell per session.** Each session owns a `tachyk cell` with its own store, write-ahead log, and Kubernetes API server bound to a loopback port. Sessions never share state.
- **No host shell.** Commands typed in the browser are tokenized and matched against a fixed allowlist, then translated into HTTP requests against that session's Cell API server. Shell operators (`;`, `|`, `&`, backticks, `$`, redirection) are rejected, and no process is ever spawned to run user input.
- **Session lifetime.** Sessions have a fixed TTL (default 15 minutes). A background reaper runs every second and deletes expired sessions together with their Cell, clones, and snapshots. Ending a session from the UI deletes it immediately. On startup and shutdown the playground removes all of its Cell data.
- **Idle auto-sleep.** Session Cells sleep after `--cell-idle-timeout` (default 3 minutes) without API traffic and wake transparently on the next request.
- **Limits.** Per-IP request and session-creation rate limits, a per-IP concurrent session cap, a global concurrent session cap, a Pod quota, and a replica limit protect the host.

## Supported Commands

These commands are accepted by the playground terminal. Some of them, such as `tachyk verify`, `tachyk cell snapshots`, and `tachyk cell restore`, exist only in the playground; see the [CLI Command Reference](cli.md) for the `tachyk` binary.

| Command | Description |
| --- | --- |
| `kubectl [--cell NAME] get <resource> [name] [-n NS \| -A] [-o wide\|json\|yaml\|name] [-l SELECTOR]` | List or read Pods, Deployments, Services, Namespaces, Events, ConfigMaps, Secrets, ReplicaSets, Nodes, ResourceQuotas, Roles, and RoleBindings. Comma-separated resources, `all`, and `--cell <name>` targeting are supported. |
| `kubectl [--cell NAME] apply -f -` | Create or replace objects from a YAML or JSON manifest (multi-document supported). In the terminal, put the command on the first line and the manifest on the following lines. |
| `kubectl [--cell NAME] describe <resource> <name> [-n NS]` | Show object details and related Events. |
| `kubectl [--cell NAME] delete <resource> <name> [-n NS]` | Delete an object. Built-in namespaces are protected. |
| `kubectl [--cell NAME] scale deployment/<name> --replicas=N` | Scale a Deployment or ReplicaSet within the replica limit. |
| `kubectl [--cell NAME] label <resource> <name> <key=value>... [-n NS]` | Add, update, or remove labels on a Namespace or namespaced resource. |
| `kubectl [--cell NAME] logs <pod> [-n NS]` | Read Pod logs from the Cell API. |
| `kubectl [--cell NAME] create namespace <name>` | Create a Namespace. |
| `kubectl [--cell NAME] version`, `cluster-info`, `api-resources` | Server version and resource discovery. |
| `tachyk cell create <name>`, `tachyk cell rm <name>` | Provision or delete an additional isolated sub-cell owned by the current session. |
| `tachyk cell status [name]`, `tachyk cell ls` | Inspect the session Cell and its sub-cells/clones. |
| `tachyk cell snapshot [id]`, `tachyk cell snapshots` | Create or list hardlinked point-in-time snapshots of the session Cell. |
| `tachyk cell clone [name] [--from-snapshot=ID]` | Clone the session Cell (or one of its snapshots) into a new isolated Cell owned by the same session. |
| `tachyk cell restore <id>` | Restore the session Cell's store directly from a hardlinked snapshot in milliseconds. |
| `tachyk cell sleep`, `tachyk cell wake` | Suspend or resume the session Cell. |
| `tachyk bench [count]` | Run a real HTTP CRUD latency and throughput benchmark (`1..=100` cycles of create/get/patch/delete) against the session Cell. |
| `tachyk verify sre-breakfix` | Validate live cluster state in namespace `incident` for the SRE Break-Fix Challenge. |
| `help`, `clear` | Show supported commands or clear the terminal. |

The UI includes six interactive multi-step scenarios with click-to-execute command blocks, a **YAML Editor** tab, and a **Cluster** resource/metrics tab:

1. **AI Agent Sandbox & Tenant CRD Isolation** — provision an ephemeral hardened AI agent sandbox and verify tenant CRD isolation.
2. **Multi-Tenant SaaS & PR Previews (`tachyk cell`)** — provision isolated `tenant-a`, `tenant-b`, and `pr-142` Cells in milliseconds, deploy distinct workloads into each using `kubectl --cell`, verify strict tenant isolation, and tear them down cleanly.
3. **Production Incident & Instant Time-Travel Recovery** — deploy a multi-resource stack into `prod`, capture a hardlinked snapshot, delete the Deployment and Secret, spin up a forensic clone, and restore the primary Cell from the snapshot in milliseconds.
4. **Live Control-Plane Speed & OpenMetrics Inspection** — execute 200–400 live HTTP CRUD calls against the session Cell with `tachyk bench`, measure real min/p50/p95/p99/max latencies, and inspect live Prometheus counters in **Cluster -> Metrics**.
5. **Live Security Hardening (`PodSecurity: restricted` + RBAC + ResourceQuota)** — enforce `pod-security.kubernetes.io/enforce=restricted`, attach a `ResourceQuota` and RBAC rules, watch PodSecurity Admission reject an insecure privileged Pod live, then harden and apply it via **YAML Editor**.
6. **SRE Break-Fix Challenge (with Live Verify)** — deploy a broken workload in `incident` (quota overflow, Service selector mismatch, missing Secret), diagnose with `kubectl`, fix it in **YAML Editor**, and confirm with `tachyk verify sre-breakfix`.

## HTTP API

| Method and path | Description |
| --- | --- |
| `GET /` | Embedded browser UI. |
| `GET /healthz` | Server health, active session count, Cell directory count, and counters. |
| `POST /api/sessions` | Create a session and start its Cell. Returns `201` with `session_id`, `cell_name`, `expires_at`, `ttl_seconds`, and `startup_ms`. Returns `429` when a per-IP limit is hit and `503` when the global cap is reached. |
| `GET /api/sessions/{id}/state` | Live JSON snapshot: Cell status, namespaces, pods, deployments, services, events, clones, snapshots, and remaining TTL. |
| `POST /api/sessions/{id}/exec` | Run an allowlisted command. Body: `{"command": "...", "manifest": "..."}` (`manifest` optional). Returns `ok`, `exit_code`, `output`, `duration_ms`, and the updated `state`. |
| `GET /api/sessions/{id}/kubeconfig` | Download an ephemeral kubeconfig that points kubectl at the session proxy and expires with the session. |
| `GET /api/sessions/{id}/k8s/...` | Kubernetes API proxy to the session Cell. Requires `Authorization: Bearer <session_id>`. Only Kubernetes API, discovery, health, and `/metrics` paths are forwarded. |
| `DELETE /api/sessions/{id}` | End the session and delete its Cells immediately. |

Example:

```bash
SESSION=$(curl -s -X POST https://play.tachyk.dev/api/sessions)
ID=$(echo "$SESSION" | tr ',' '\n' | grep '"session_id"' | cut -d'"' -f4)

curl -s -X POST "https://play.tachyk.dev/api/sessions/$ID/exec" \
  -H 'content-type: application/json' \
  -d '{"command":"kubectl apply -f -","manifest":"apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: nginx\nspec:\n  replicas: 1\n  selector:\n    matchLabels:\n      app: nginx\n  template:\n    metadata:\n      labels:\n        app: nginx\n    spec:\n      containers:\n      - name: nginx\n        image: nginx:1.27\n"}'

curl -s -X POST "https://play.tachyk.dev/api/sessions/$ID/exec" \
  -H 'content-type: application/json' \
  -d '{"command":"kubectl get pods"}'

curl -s -X DELETE "https://play.tachyk.dev/api/sessions/$ID"
```

## Scenarios, Deep-Links, Kubeconfig & Funnel Telemetry

- **Guided Scenarios & Free Sandbox**: The UI includes six guided scenarios (starting with *AI Agent Sandbox & Tenant CRD Isolation*) plus a 1-click *Free Sandbox (Kubernetes 1.38)* mode with a collapsible guide pane.
- **URL Hash Deep-Links**: Append `#<scenario-id>` (for example `/#free-sandbox`, `/#ai-agent-sandbox`, `/#multi-tenant-cells`, `/#time-travel-recovery`, `/#live-benchmark`, `/#security-hardening`, `/#sre-breakfix`) to open a scenario directly.
- **Scoped Kubeconfig Export**: Download or copy a session-scoped kubeconfig via `GET /api/sessions/<id>/kubeconfig` (optional `?cell=<name>`) or `tachyk cell kubeconfig [name]`. Requests are authenticated with the session bearer token against `/api/sessions/<id>/k8s` (or `/api/sessions/<id>/cells/<cell>/k8s`) and automatically rejected once the session expires or is deleted.
- **Anonymous Funnel Telemetry**: Zero-PII server-side counters (`sessions_started`, `first_command_executed`, `scenarios_completed`, `install_command_copied`, `kubeconfig_exported`) are exposed on `GET /api/stats` (JSON) and `GET /metrics` (Prometheus exposition format).

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--listen` | `127.0.0.1:8787` | Bind address. Keep it on loopback behind a tunnel or reverse proxy. |
| `--ttl` | `15m` | Session time-to-live. |
| `--cell-idle-timeout` | `3m` | Idle time before a session Cell sleeps (`0` disables). |
| `--max-sessions` | `32` | Global concurrent session cap. |
| `--max-sessions-per-ip` | `3` | Concurrent sessions per client IP. |
| `--creates-per-minute` | `6` | New sessions per client IP per rolling minute. |
| `--requests-per-minute` | `240` | API requests per client IP per rolling minute. |
| `--max-pods` | `20` | Pod quota per session Cell. |
| `--max-replicas` | `10` | Replica limit per Deployment scale or apply. |
| `--public-url` | derived from `Host` | Public base URL written into downloadable kubeconfigs. |
| `--trust-proxy-headers` | off | Use `CF-Connecting-IP` for client identification when the connection comes from loopback. |

The playground stores Cell data under `<data-dir>/playground/cells`.

## Deployment Notes

For an internet-facing deployment, bind the server to loopback, place it behind a Cloudflare Tunnel or another TLS-terminating reverse proxy, run it as an unprivileged user, and set `--trust-proxy-headers` so rate limits apply per real client IP. A systemd unit with `MemoryMax=`, `TasksMax=`, `ProtectSystem=strict`, and `NoNewPrivileges=yes` keeps resource usage bounded.

## Scope

Playground Cells serve the Kubernetes API and its built-in controllers (for example Deployments create ReplicaSets and Pods, and Pod status is projected), but they do not run container processes. Workloads therefore appear as API objects with projected status, and `kubectl logs` usually returns no container output.
