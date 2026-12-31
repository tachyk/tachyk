# Local Development and CI (`tachyk dev`)

The `--k8s-http` server examples on this page use mutual TLS and authentication. Create the certificates once in `/var/lib/tachyk/pki` or replace these paths with the certificates of your cluster. Connect Kubernetes clients over HTTPS with credentials, and give node agents and CLI clients the matching certificate options. See [Kubernetes API Defaults](security-and-compat.md#kubernetes-api-defaults).

`tachyk dev` boots a complete, isolated single-node Kubernetes API server, in-memory store, scheduler, and deployment reconciler directly as a native process on `127.0.0.1`. It requires no Docker daemon, no container-in-container image pulls, and no manual TLS or kubeconfig flags.

## Quickstart

Start a local cluster in the foreground (Ctrl+C stops it cleanly):

```sh
tachyk dev
```

Start a detached local cluster in the background and wait until `/readyz` returns `200 OK`:

```sh
tachyk dev up --detach --wait-ready
kubectl get namespaces
```

Inspect status, pipe kubeconfig, stop, or wipe all local state:

```sh
tachyk dev status
tachyk dev status --output json
tachyk dev kubeconfig > /tmp/kubeconfig.yaml
tachyk dev down
tachyk dev reset
```

## CLI Reference

| Command | Description |
| --- | --- |
| `tachyk dev` / `tachyk dev up` | Boot a local single-node Kubernetes cluster on `127.0.0.1`. |
| `tachyk dev status [--name <cluster>] [--output text\|json]` | Show running state, PID, HTTPS API endpoint, kubeconfig path, uptime, and live `/readyz` probe result. |
| `tachyk dev kubeconfig [--name <cluster>]` | Print the standalone kubeconfig YAML to stdout for piping in scripts and CI. |
| `tachyk dev down [--name <cluster>]` | Gracefully stop the running cluster (`SIGTERM`), remove its kubeconfig context from `~/.kube/config`, and preserve persistent state (or remove ephemeral state). |
| `tachyk dev reset [--name <cluster>]` | Stop the cluster if running, remove its kubeconfig context, and delete all state directories and PKI files. |

### Key Flags for `tachyk dev` / `tachyk dev up`

- `--name <cluster>`: Cluster instance name (default `default`). Allows running multiple isolated clusters side-by-side with separate ports, data directories, PKI, and kubeconfig contexts (`tachyk-dev` for `default`, `tachyk-dev-<name>` otherwise).
- `--port <port>`: TCP port to bind on `127.0.0.1`. Defaults to `6443` if available, or automatically selects a free local port when `6443` is busy. Pass `--port 0` to always request an OS-assigned free port.
- `--detach`: Run the cluster as a detached background daemon, returning only after `/readyz` succeeds and any `--apply` manifests have been loaded.
- `--ephemeral`: Store WAL, PKI, and runtime files in a temporary directory that is automatically deleted on exit or `tachyk dev down`.
- `--apply <path>`: Apply one or more Kubernetes YAML/JSON manifest files or directories (repeatable) immediately on boot once the API server is ready. Multi-document YAML files are applied in document order and updated idempotently if a resource already exists.
- `--wait-ready`: Wait until `GET https://127.0.0.1:<port>/readyz` returns `200 OK` before reporting ready (implied with `--detach` and `--apply`).
- `--kubeconfig <path>`: Write the standalone kubeconfig to a custom path instead of `<data-dir>/kubeconfig.yaml`.
- `--no-kubeconfig-merge`: Do not modify `~/.kube/config` (recommended for CI runners and automated tests).
- `--data-dir <dir>` (global): Override the default XDG state directory (`$XDG_DATA_HOME/tachyk/dev/<name>` or `~/.local/share/tachyk/dev/<name>`).

## Running Multiple Isolated Clusters Side-by-Side

```sh
tachyk dev up --name api-v1 --port 0 --detach --apply ./manifests/v1/
tachyk dev up --name api-v2 --port 0 --detach --apply ./manifests/v2/

tachyk dev status --name api-v1
tachyk dev status --name api-v2

KUBECONFIG=<(tachyk dev kubeconfig --name api-v1) kubectl get namespaces
tachyk dev reset --name api-v1
tachyk dev reset --name api-v2
```

## GitHub Actions and CI Usage

Because `tachyk dev` needs no Docker daemon or nested container runtime, it works on standard Linux CI runners without privileged Docker-in-Docker setup:

```yaml
jobs:
  integration:
    runs-on: ${{ fromJSON((github.event_name == 'pull_request' || github.event_name == 'pull_request_target') && '["self-hosted", "Linux", "X64", "hetzner", "tachyk-ephemeral"]' || '["self-hosted", "Linux", "X64", "hetzner", "tachyk"]') }}
    steps:
      - uses: actions/checkout@v4
      - name: Install tachyk
        run: |
          curl -fsSL -o install.sh https://github.com/tachyk/tachyk/releases/download/v0.5.0/install.sh
          curl -fsSL -o install.sh.sigstore.json https://github.com/tachyk/tachyk/releases/download/v0.5.0/install.sh.sigstore.json
          cosign verify-blob --bundle install.sh.sigstore.json \
            --certificate-identity-regexp '^https://github\.com/tachyk/tachyk/\.github/workflows/release\.yml@refs/tags/v0\.5\.0$' \
            --certificate-oidc-issuer https://token.actions.githubusercontent.com \
            install.sh
          sh install.sh --version v0.5.0 --verify-cosign
      - name: Start ephemeral local cluster with test manifests
        run: |
          tachyk dev up \
            --name ci \
            --port 0 \
            --detach \
            --ephemeral \
            --wait-ready \
            --no-kubeconfig-merge \
            --kubeconfig "$RUNNER_TEMP/kubeconfig.yaml" \
            --apply ./k8s/test-fixtures/
          echo "KUBECONFIG=$RUNNER_TEMP/kubeconfig.yaml" >> "$GITHUB_ENV"
      - name: Run Kubernetes integration tests
        run: |
          kubectl get namespaces
          kubectl get all -A
      - name: Tear down ephemeral cluster
        if: always()
        run: tachyk dev reset --name ci
```

## Workflow Comparison vs. `kind` and `k3d`

| Aspect | `tachyk dev` | `kind` / `k3d` |
| --- | --- | --- |
| Container daemon required | None (single native Rust binary) | Docker or Podman daemon required |
| Node image pull | None | Pulls and unpacks node container images before first boot |
| Startup workflow | `tachyk dev up --detach --apply ./manifests/` | `kind create cluster` / `k3d cluster create` followed by separate `kubectl apply` |
| TLS and kubeconfig | Auto-generated local ECDSA PKI + standalone kubeconfig + optional `~/.kube/config` merge with automatic context restore on `down` | Generated inside container + merged into `~/.kube/config` |
| Multi-cluster isolation | Native `--name <cluster>` + `--port 0` + isolated XDG/temp data directories | Separate Docker containers and networks per cluster name |
| CI cleanup | `--ephemeral` auto-removes temp directory on exit, or `tachyk dev reset` | `kind delete cluster` / `k3d cluster delete` |

Use `tachyk dev` when you want fast local API/controller/manifest iteration and CI integration tests without Docker-in-Docker overhead. For full multi-container node-agent or kernel-level CNI/overlay tests, run `tachyk serve` and `tachyk agent` on Linux hosts or VMs as described in [Node Agent and Runtime](node-agent.md) and [Networking](networking.md).

## Manual Control Plane and Benchmarks

To run the control plane manually with the Kubernetes HTTP shim enabled, apply manifests, or run the built-in benchmark suite on your own hardware:

```bash
# Start the control plane with the kubectl/Helm HTTP shim enabled
tachyk serve --listen 127.0.0.1:7443 --k8s-http 127.0.0.1:8080 --rbac --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt --data-dir /tmp/tachyk-data

# Apply standard Kubernetes manifests directly or via kubectl
tachyk apply -f deployment.yaml --addr 127.0.0.1:7443 --tls-ca /var/lib/tachyk/pki/ca.crt --tls-cert /var/lib/tachyk/pki/admin.crt --tls-key /var/lib/tachyk/pki/admin.key
kubectl --server=https://127.0.0.1:8080 --certificate-authority=/var/lib/tachyk/pki/ca.crt --client-certificate=/var/lib/tachyk/pki/admin.crt --client-key=/var/lib/tachyk/pki/admin.key get pods -A

# Run the built-in benchmark suite on your own hardware
tachyk bench --data-dir /tmp/tachyk-bench
```

For a single-node cluster from `main`, start the control plane with `--scheduler` and run `sudo tachyk agent --node node-1 --addr 127.0.0.1:7443 --runtime oci --work-dir /var/lib/tachyk/work`. The agent sets up per-pod networking and ClusterIP and NodePort Service routing without requiring `--overlay`.

On Linux, unprivileged `tachyk dev` and `tachyk agent` map subordinate user and group IDs when `newuidmap` and `newgidmap` are available, so multi-UID images such as `nginx` can run without root. Per-pod network namespaces and ClusterIP Service routing on a single node require running `tachyk agent` as root; see [Node Agent and Runtime](node-agent.md).
