# Deploying tachyk on OpenStack

The `--k8s-http` server examples on this page use mutual TLS and authentication. Create the certificates once in `/var/lib/tachyk/pki` or replace these paths with the certificates of your cluster. Connect Kubernetes clients over HTTPS with credentials, and give node agents and CLI clients the matching certificate options. See [Kubernetes API Defaults](security-and-compat.md#kubernetes-api-defaults).

tachyk runs anywhere — any cloud, on-premises, bare metal, edge, or air-gapped. On OpenStack, you can install the single `tachyk` binary on standard Linux virtual machines created with Nova. The built-in VXLAN or WireGuard overlay connects pods across nodes, and any S3-compatible object store can hold encrypted backups. No OpenStack-specific agent is required for this deployment.

To enable native node metadata, automatic removal of deleted servers, and worker autoscaling, see [Native Nova and Keystone Integration](#9-native-nova-and-keystone-integration). This integration is opt-in.

This guide deploys one control plane and several workers. The control-plane VM also runs an agent so that every node can run pods. Service availability, naming, and quotas differ between OpenStack clouds; check yours before starting.

## 1. Create the network and security group

Create a private network and a subnet that does not overlap the pod network (`10.244.0.0/16`) or the Service network (`10.96.0.0/12`). Connect the subnet to a router so the VMs can reach the internet, or use a private registry mirror for air-gapped installations.

```bash
openstack network create tachyk-net
openstack subnet create tachyk-subnet --network tachyk-net \
  --subnet-range 10.20.0.0/24 --dns-nameserver 1.1.1.1
openstack router add subnet <router> tachyk-subnet

openstack security group create tachyk-nodes \
  --description "tachyk cluster nodes"
```

Add the following ingress rules. Limit cluster traffic to members of the same security group.

| Protocol | Port | Source | Purpose |
| --- | --- | --- | --- |
| TCP | 7443 | `tachyk-nodes` | Agent and worker connections to `tachyk serve` |
| UDP | 4789 | `tachyk-nodes` | VXLAN overlay; needed only with `--overlay-mode vxlan` |
| UDP | 51820 | `tachyk-nodes` | WireGuard overlay; needed only with WireGuard auto-mesh or WireGuard mode |
| UDP | 51821 | `tachyk-nodes` | Optional WireGuard relay on the control plane |
| TCP | Configured Raft ports | `tachyk-nodes` | Raft peers in a highly available control plane (`--raft-addr`) |
| TCP | 6443 | Administrator network | Kubernetes API |
| TCP | 22 | Administrator network | SSH administration |
| TCP/UDP | 30000-32767 | As required by the application | NodePort services |

```bash
SG_ID=$(openstack security group show tachyk-nodes -f value -c id)

openstack security group rule create "$SG_ID" --ingress --ethertype IPv4 \
  --protocol tcp --dst-port 7443 --remote-group "$SG_ID"
openstack security group rule create "$SG_ID" --ingress --ethertype IPv4 \
  --protocol udp --dst-port 4789 --remote-group "$SG_ID"
openstack security group rule create "$SG_ID" --ingress --ethertype IPv4 \
  --protocol udp --dst-port 51820 --remote-group "$SG_ID"

ADMIN_CIDR=203.0.113.0/24   # replace with your administration network
openstack security group rule create "$SG_ID" --ingress --ethertype IPv4 \
  --protocol tcp --dst-port 22 --remote-ip "$ADMIN_CIDR"
openstack security group rule create "$SG_ID" --ingress --ethertype IPv4 \
  --protocol tcp --dst-port 6443 --remote-ip "$ADMIN_CIDR"
```

Keep the default egress rules, which allow nodes to reach the metadata service, DNS, and image registries. If you use a custom `--overlay-port`, open that UDP port instead. The overlay encapsulates pod traffic between nodes, so no allowed address pairs are needed for cross-node pod traffic. Keep Neutron port security enabled.

## 2. Create servers in an anti-affinity group

Use separate server groups for control-plane and worker nodes. `anti-affinity` places each server on a different compute host and fails if that is impossible. `soft-anti-affinity` prefers different hosts but still starts the server when there are not enough hosts.

```bash
openstack server group create --policy anti-affinity tachyk-control-plane
openstack server group create --policy soft-anti-affinity tachyk-workers
openstack keypair create --public-key ~/.ssh/id_ed25519.pub tachyk-key

CP_GROUP=$(openstack server group show tachyk-control-plane -f value -c id)
openstack server create tachyk-cp-1 \
  --image ubuntu-24.04 --flavor m1.medium \
  --network tachyk-net --key-name tachyk-key \
  --security-group tachyk-nodes \
  --hint group="$CP_GROUP" \
  --config-drive --wait
```

## 3. Attach volumes for the data directory

Put `/var/lib/tachyk` on a separate block volume so cluster state survives replacement of the VM. Create the volume in the same availability zone as its server. Format it only once, when it is new; formatting an existing volume destroys its data.

```bash
openstack volume create --size 20 tachyk-cp-1-data
openstack server add volume tachyk-cp-1 tachyk-cp-1-data
```

On the VM, identify the new disk with `lsblk`. The device name may differ from the name reported by OpenStack. The serial number under `/dev/disk/by-id/` can help identify the disk.

```bash
lsblk
DEV=/dev/disk/by-id/virtio-<volume-id-prefix>   # replace with the new data disk

sudo mkfs.ext4 "$DEV"
sudo mkdir -p /var/lib/tachyk
UUID=$(sudo blkid -s UUID -o value "$DEV")
echo "UUID=$UUID /var/lib/tachyk ext4 defaults,nofail 0 2" | sudo tee -a /etc/fstab
sudo systemctl daemon-reload
sudo mount -a
```

Mount the volume before starting tachyk. Add `RequiresMountsFor=/var/lib/tachyk` to the `[Unit]` section of the tachyk service (for example, with `systemctl edit tachyk-server`). You can also create the server with `--block-device-mapping` to attach a volume at boot. Detach a volume only after stopping tachyk and unmounting it.

## 4. Start the control plane

Install tachyk as described in [Installation](installation.md), then record the VM's private address:

```bash
curl -fsSL -o install.sh https://github.com/tachyk/tachyk/releases/download/v0.5.1/install.sh && \
curl -fsSL -o install.sh.sigstore.json https://github.com/tachyk/tachyk/releases/download/v0.5.1/install.sh.sigstore.json && \
cosign verify-blob --bundle install.sh.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/tachyk/tachyk/\.github/workflows/release\.yml@refs/tags/v0\.5\.1$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  install.sh && \
sudo sh install.sh --version v0.5.1 --verify-cosign
NODE_IP=$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -n1)
echo "$NODE_IP"
```

The following units run the control plane and a local agent. The Kubernetes API listens only on loopback; use an SSH tunnel or configure authentication and TLS before exposing it. Configure mutual TLS for the native API in production as described in [Security and Compatibility](security-and-compat.md).

```bash
sudo install -d -m 0700 /etc/tachyk
printf 'TACHYK_NODE_IP=%s\nTACHYK_OVERLAY_MODE=vxlan\n' "$NODE_IP" \
  | sudo tee /etc/tachyk/node.env >/dev/null

sudo tee /etc/systemd/system/tachyk-server.service >/dev/null <<'EOF'
[Unit]
Description=tachyk control plane
After=network-online.target
Wants=network-online.target
RequiresMountsFor=/var/lib/tachyk

[Service]
ExecStart=/usr/local/bin/tachyk serve --data-dir /var/lib/tachyk --listen 0.0.0.0:7443 --k8s-http 127.0.0.1:6443 --rbac --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt --scheduler
Restart=always
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

sudo tee /etc/systemd/system/tachyk-agent.service >/dev/null <<'EOF'
[Unit]
Description=tachyk node agent
After=network-online.target tachyk-server.service
Requires=tachyk-server.service
RequiresMountsFor=/var/lib/tachyk

[Service]
EnvironmentFile=/etc/tachyk/node.env
ExecStart=/usr/local/bin/tachyk agent --addr 127.0.0.1:7443 --node tachyk-cp-1 --work-dir /var/lib/tachyk/agent
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now tachyk-server
sudo systemctl enable --now tachyk-agent
```

For a highly available control plane, add `--node-id`, `--raft-addr`, and `--peers` to each server and keep `--tls-cert`, `--tls-key`, and `--tls-client-ca` so Raft peers use mutual TLS. Multi-member clusters refuse to start without mutual TLS unless `--insecure-raft-plaintext` is explicitly set for an isolated network. See [Raft High Availability](raft-ha.md#5-cli-flags--subcommands).

If the control plane has no separate data volume, remove the `RequiresMountsFor` lines. To use encrypted WireGuard, add `--wg-auto-mesh` to the `tachyk serve` command and replace the `TACHYK_OVERLAY_MODE` line on every node with `TACHYK_OVERLAY_MODE=wireguard` and `TACHYK_WG_AUTO_MESH=true`. All nodes must use the same mode.

## 5. Create workers with cloud-init

The worker image must include `cosign`; the boot commands below verify both the
installer and the release with it and stop if verification fails.

Save the following as `worker-cloud-init.yaml`. Replace `10.20.0.10` with the private address of the control plane. The worker discovers its own private IPv4 address and host name at first boot. Treat any join token added to user data as a secret, because user data is available through the instance metadata service.

```yaml
#cloud-config
package_update: true
packages:
  - ca-certificates
  - curl
  - iproute2
  - iptables
  - wireguard-tools

write_files:
  - path: /usr/local/sbin/tachyk-worker-start
    permissions: "0755"
    content: |
      #!/bin/sh
      set -eu
      NODE_IP=$(ip -4 route get 10.20.0.10 | awk '{for (i = 1; i <= NF; i++) if ($i == "src") print $(i + 1)}')
      test -n "$NODE_IP"
      exec /usr/local/bin/tachyk join \
        --url 10.20.0.10:7443 \
        --node-name "$(hostname -s)" \
        --node-ip "$NODE_IP" \
        --work-dir /var/lib/tachyk/agent \
        --overlay-mode vxlan

  - path: /etc/systemd/system/tachyk-agent.service
    permissions: "0644"
    content: |
      [Unit]
      Description=tachyk worker
      After=network-online.target
      Wants=network-online.target

      [Service]
      ExecStart=/usr/local/sbin/tachyk-worker-start
      Restart=always
      RestartSec=2

      [Install]
      WantedBy=multi-user.target

runcmd:
  - [sh, -c, "curl -fsSL -o install.sh https://github.com/tachyk/tachyk/releases/download/v0.5.1/install.sh && curl -fsSL -o install.sh.sigstore.json https://github.com/tachyk/tachyk/releases/download/v0.5.1/install.sh.sigstore.json && cosign verify-blob --bundle install.sh.sigstore.json --certificate-identity-regexp '^https://github\.com/tachyk/tachyk/\.github/workflows/release\.yml@refs/tags/v0\.5\.1$' --certificate-oidc-issuer https://token.actions.githubusercontent.com install.sh && sh install.sh --version v0.5.1 --verify-cosign"]
  - [systemctl, daemon-reload]
  - [systemctl, enable, --now, tachyk-agent]
```

Create the workers:

```bash
WORKER_GROUP=$(openstack server group show tachyk-workers -f value -c id)
for i in 1 2; do
  openstack server create "tachyk-worker-$i" \
    --image ubuntu-24.04 --flavor m1.medium \
    --network tachyk-net --key-name tachyk-key \
    --security-group tachyk-nodes \
    --hint group="$WORKER_GROUP" \
    --user-data worker-cloud-init.yaml \
    --config-drive
done
```

`--config-drive` delivers user data even when the metadata service is unreachable. Check progress with `sudo cloud-init status --long` and `sudo journalctl -u tachyk-agent`. You can also generate worker user data with `tachyk autoscaler cloud-init`; see [Autoscaling](autoscaling.md). To let the autoscaler create and remove Nova workers automatically, see [Node Autoscaler Configuration](#node-autoscaler-configuration).

## 6. MTU

OpenStack tunnel networks usually give VMs a smaller MTU than the underlying network. On a 1500-byte physical network, a VXLAN tenant network typically provides 1450 bytes and a Geneve tenant network 1442 bytes. Check the value with:

```bash
openstack network show tachyk-net -f value -c mtu
ip -o link show
```

tachyk detects the uplink from the route to its peers and subtracts the overhead of its own overlay. The same MTU is applied to pod interfaces, veth pairs, `tachyk-br0`, and the overlay device.

| Overlay | Overhead | Pod MTU on a 1500 uplink | Pod MTU on a 1450 uplink | Pod MTU on a 1442 uplink |
| --- | ---: | ---: | ---: | ---: |
| VXLAN over IPv4 | 50 | 1450 | 1400 | 1392 |
| VXLAN over IPv6 | 70 | 1430 | 1380 | 1372 |
| WireGuard over IPv4 | 60 | 1440 | 1390 | 1382 |
| WireGuard over IPv6 | 80 | 1420 | 1370 | 1362 |

If part of the path between nodes has a smaller MTU that the VMs cannot see, set the same `--overlay-mtu` on every node to a value small enough for that path. The pod MTU follows it automatically.

### Live test

On a three-node OpenStack cluster with a 1442-byte uplink, tachyk selected 1392 bytes for VXLAN and 1382 bytes for WireGuard on every pod interface, veth pair, bridge, and overlay device. In each mode, all six directed pod-to-pod paths passed full-size pings with the Don't Fragment (DF) flag and 16 MiB TCP transfers with matching checksums, without fragmentation. Setting the pod MTU manually above the calculated value caused `tachyk doctor` to report a warning.

Check the result on each node:

```bash
sudo journalctl -u tachyk-agent | grep 'mtu:'
sudo tachyk doctor
```

See [Networking](networking.md#pod-and-overlay-mtu) for all options.

## 7. Floating IPs

Only the control plane or an ingress node normally needs a floating IP. Nodes communicate with each other over private addresses. Do not use a floating IP as `--node-ip`, because Neutron translates the floating IP and the guest interface does not receive it.

```bash
FIP=$(openstack floating ip create <external-network> -f value -c floating_ip_address)
openstack server add floating ip tachyk-cp-1 "$FIP"
```

The floating IP remains filtered by the security group. To reach the loopback-only Kubernetes API from the example above:

```bash
ssh -N -L 6443:127.0.0.1:6443 ubuntu@<floating-ip>
```

Workers can connect through a VPN or bastion host without any floating IP.

## 8. Backups to S3-compatible object storage

Use Swift S3 compatibility or Ceph RADOS Gateway to store encrypted backups. Create the bucket beforehand and store S3 credentials in `/etc/tachyk/s3-creds.json` with mode `0600`.

### Swift S3 API

If your cloud enables the Swift `s3api` middleware, create EC2 credentials for a user and use the S3 endpoint supplied by the cloud:

```bash
openstack ec2 credentials create
openstack container create tachyk-backups
```

Use the `access` and `secret` values from the EC2 credential as `access_key_id` and `secret_access_key`.

```bash
tachyk --data-dir /var/lib/tachyk backup create s3://tachyk-backups/prod/ \
  --s3-endpoint https://s3.example.com \
  --s3-region RegionOne \
  --s3-path-style \
  --s3-credentials-file /etc/tachyk/s3-creds.json \
  --encrypt-key-file /etc/tachyk/backup.key
```

tachyk does not write backups through the native Swift API. If the cloud does not expose an S3-compatible endpoint, use another S3-compatible store.

### Ceph RADOS Gateway

Create an S3 user with `radosgw-admin user create` on the Ceph cluster, create a bucket, and use the Ceph user's S3 keys:

```bash
tachyk --data-dir /var/lib/tachyk backup create s3://tachyk-backups/prod/ \
  --s3-endpoint https://rgw.example.com \
  --s3-region us-east-1 \
  --s3-path-style \
  --s3-credentials-file /etc/tachyk/s3-creds.json \
  --encrypt-key-file /etc/tachyk/backup.key
```

The region must match the region configured on the object store. Keep the encryption key outside the bucket. Verify a restore on a separate VM before relying on the backups. For scheduled backups, list operations, and restore steps, see [Backup and Restore](backup-restore.md).

## 9. Native Nova and Keystone Integration

The default cloud provider is `--cloud-provider none`, which keeps tachyk independent of the underlying infrastructure. Enable `--cloud-provider openstack` to add the following capabilities.

This integration is available on main and in the next release. It is not included in a release yet; coming in v0.6.0.

### What Opt-In OpenStack Integration Provides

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
   - Discovers the Nova `compute` v2.1 endpoint from the Keystone service catalog for the selected region and interface (`public`, `internal`, `admin`), with custom CA PEM bundle support (`cacert` / `OS_CACERT`). TLS certificate verification cannot be disabled; for a private CA, configure `cacert` or `OS_CACERT`.
3. **Nova Node Lifecycle Controller (`tachyk serve --cloud-provider openstack`)**
   - Periodically reconciles Kubernetes `Node` objects that carry an `openstack:///<instance-uuid>` `spec.providerID` against Nova v2.1.
   - Automatically removes both the Kubernetes `Node` object and the native node entry when the backing Nova server no longer exists (HTTP 404) or is in `DELETED` / `SOFT_DELETED` state.
4. **Cluster Node Autoscaler Nova Provider (`tachyk autoscaler run`)**
   - Implements the `CloudNodeProvider` trait for `provider: openstack`.
   - Supports flavor and image names or UUIDs, Neutron `network_ids` and `port_ids` (string/UUID), `security_groups`, `server_group_id` (anti-affinity / soft-anti-affinity via `os:scheduler_hints`), SSH key pair, `config_drive`, and cloud-init worker bootstrap (`--cloud-provider openstack` injected automatically).
   - Handles asynchronous Nova `BUILD` states, quota errors (HTTP 403/413/429), idempotent server naming and sanitized Nova metadata tags (`tachyk.dev:managed-by`, `tachyk.dev:node-pool`), and automatic server cleanup if a newly provisioned VM enters `ERROR` or times out.

### Control-Plane Setup

```bash
tachyk serve \
  --listen 0.0.0.0:7443 \
  --k8s-http 0.0.0.0:6443 --rbac --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt \
  --data-dir /var/lib/tachyk \
  --scheduler \
  --cloud-provider openstack \
  --openstack-clouds-file /etc/openstack/clouds.yaml \
  --openstack-cloud production \
  --openstack-region RegionOne
```

### Worker Join Setup

```bash
tachyk join \
  --url 10.0.0.10:7443 \
  --token-file /etc/tachyk/join-token \
  --cloud-provider openstack
```

### Node Autoscaler Configuration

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
    tachyk_version: v0.5.1
    node_cpu_millis: 2000
    node_memory_mib: 2048
    openstack_clouds_file: /etc/openstack/clouds.yaml
    openstack_cloud: production
    openstack_region: RegionOne
```

Set `tachyk_version` to the release that includes this integration, or build and install the current main branch on the workers; v0.5.1 does not support `--cloud-provider`.

Run the autoscaler:

```bash
tachyk autoscaler run \
  --config /etc/tachyk/node-pools.yaml \
  --api http://127.0.0.1:6443 \
  --interval-secs 15
```

## 10. Terraform / OpenTofu

The OpenStack module in [tachyk/terraform-null-tachyk](https://github.com/tachyk/terraform-null-tachyk/tree/main/modules/openstack) can provision these nodes. Leave `pod_mtu` and `overlay_mtu` unset to use automatic detection. Set `pod_mtu` to override the MTU of pod interfaces, veth pairs, and the pod bridge, or `overlay_mtu` to override the MTU of the overlay device.

In `tachyk/terraform-null-tachyk`, set `cloud_provider = "openstack"` together with `openstack_clouds_file`, `openstack_cloud`, and `openstack_region` on the root module or any provider module (including `modules/openstack`), and configure OpenStack node pools in `modules/node-autoscaler`.

The optional host firewall (`tachyk serve --host-firewall`) applies on the control-plane host in addition to these security group rules. It covers the ports above except VXLAN, which it drops; use WireGuard when enabling it. See [Host Firewall](kernel-security.md#host-firewall).
