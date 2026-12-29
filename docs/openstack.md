# OpenStack Nova & Keystone Integration

tachyk runs anywhere — any cloud, on-premises, bare metal, edge, or air-gapped — with a vendor-neutral default (`--cloud-provider none`). When running on OpenStack, you can opt in to native Nova and Keystone v3 integration with `--cloud-provider openstack`.

## What Opt-In OpenStack Integration Provides

1. **Kubernetes Node Identity, Topology, and Addresses (`tachyk agent` / `tachyk join --cloud-provider openstack`)**
   - Discovers instance metadata from OpenStack **config-drive** (preferred, mounted or local directory containing `openstack/latest/meta_data.json`) with automatic fallback to the OpenStack **metadata service** (`http://169.254.169.254/openstack/latest/meta_data.json`). The flavor name and the local/public IPv4 addresses are read from the EC2-compatible `ec2/latest/meta-data.json` document (or the `local-ipv4` / `public-ipv4` endpoints), because Nova's `meta_data.json` does not include the flavor. Nova metadata does not carry the Keystone region either: set `TACHYK_OPENSTACK_REGION` or `OS_REGION_NAME` on the node, which autoscaler-provisioned OpenStack workers receive automatically from the pool's `openstack_region`.
   - Populates and preserves Kubernetes Node fields across node refreshes:
     - `spec.providerID`: `openstack:///<instance-uuid>` (matching the standard Kubernetes OpenStack cloud-provider triple-slash format)
     - `metadata.labels["topology.kubernetes.io/region"]` (when region metadata or `OS_REGION_NAME` is present)
     - `metadata.labels["topology.kubernetes.io/zone"]` (OpenStack availability zone)
     - `metadata.labels["node.kubernetes.io/instance-type"]` (OpenStack flavor name)
     - `status.addresses`: `InternalIP`, `ExternalIP` (when a floating/public IPv4 is present), and `Hostname`
2. **Keystone v3 Authentication & Service Catalog Discovery**
   - Pure-Rust Keystone v3 client supporting:
     - **Application Credentials** (preferred: `application_credential_id` + `application_credential_secret`, or `application_credential_name` + username/domain)
     - **Password Authentication** (username, password, project name/ID, user/project domain)
   - Loads credentials from standard `clouds.yaml` (`--openstack-clouds-file` / `OS_CLIENT_CONFIG_FILE`, `--openstack-cloud` / `OS_CLOUD`) and `OS_*` environment variables (`OS_AUTH_URL`, `OS_APPLICATION_CREDENTIAL_ID`, `OS_APPLICATION_CREDENTIAL_SECRET`, `OS_USERNAME`, `OS_PASSWORD`, `OS_PROJECT_NAME`, `OS_REGION_NAME`, `OS_INTERFACE`, `OS_CACERT`).
   - Caches tokens in memory and refreshes automatically before expiry or on HTTP 401.
   - Discovers the Nova `compute` v2.1 endpoint from the Keystone service catalog for the selected region and interface (`public`, `internal`, `admin`), with custom CA PEM bundle support (`cacert` / `OS_CACERT`).
3. **Nova Node Lifecycle Controller (`tachyk serve --cloud-provider openstack`)**
   - Periodically reconciles Kubernetes `Node` objects that carry an `openstack:///<instance-uuid>` `spec.providerID` against Nova v2.1.
   - Automatically removes both the Kubernetes `Node` object and the native node entry when the backing Nova server no longer exists (HTTP 404) or is in `DELETED` / `SOFT_DELETED` state.
4. **Cluster Node Autoscaler Nova Provider (`tachyk autoscaler run`)**
   - Implements the `CloudNodeProvider` trait for `provider: openstack`.
   - Supports flavor and image names or UUIDs, Neutron `network_ids` and `port_ids` (string/UUID), `security_groups`, `server_group_id` (anti-affinity / soft-anti-affinity via `os:scheduler_hints`), SSH key pair, `config_drive`, and cloud-init worker bootstrap (`--cloud-provider openstack` injected automatically).
   - Handles asynchronous Nova `BUILD` states, quota errors (HTTP 403/413/429), idempotent server naming and sanitized Nova metadata tags (`tachyk.dev:managed-by`, `tachyk.dev:node-pool`), and automatic server cleanup if a newly provisioned VM enters `ERROR` or times out.

## Control-Plane Setup

```bash
tachyk serve \
  --listen 0.0.0.0:7443 \
  --k8s-http 0.0.0.0:6443 \
  --data-dir /var/lib/tachyk \
  --scheduler \
  --cloud-provider openstack \
  --openstack-clouds-file /etc/openstack/clouds.yaml \
  --openstack-cloud production \
  --openstack-region RegionOne
```

## Worker Join Setup

```bash
tachyk join \
  --url 10.0.0.10:7443 \
  --token "$TACHYK_JOIN_TOKEN" \
  --cloud-provider openstack
```

## Node Autoscaler Configuration

```yaml
pools:
  - name: os-workers
    provider: openstack
    min_nodes: 1
    max_nodes: 6
    server_type: tachyk.small
    location: nova
    image: ubuntu-24.04
    ssh_keys:
      - ops-key
    network_ids:
      - f5123fbc-fe93-4285-98e1-bbc25ff4e3af
    security_groups:
      - default
    server_group_id: c956db93-0f4a-4c8a-bbc2-4d6af53c83f7
    config_drive: true
    join_url: 10.0.0.10:7443
    join_token_env: TACHYK_JOIN_TOKEN
    tachyk_version: v0.5.0
    node_cpu_millis: 2000
    node_memory_mib: 2048
    openstack_clouds_file: /etc/openstack/clouds.yaml
    openstack_cloud: production
    openstack_region: RegionOne
```

Run the autoscaler:

```bash
tachyk autoscaler run \
  --config /etc/tachyk/node-pools.yaml \
  --api http://127.0.0.1:6443 \
  --interval-secs 15
```

## Terraform / OpenTofu

In `tachyk/terraform-null-tachyk`, set `cloud_provider = "openstack"` together with `openstack_clouds_file`, `openstack_cloud`, and `openstack_region` on the root module or any provider module (including `modules/openstack`), and configure OpenStack node pools in `modules/node-autoscaler`.
