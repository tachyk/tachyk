# Running tachyk on Cozystack

The `--k8s-http` server examples on this page use mutual TLS and authentication. Create the certificates once in `/var/lib/tachyk/pki` or replace these paths with the certificates of your cluster. Connect Kubernetes clients over HTTPS with credentials, and give node agents and CLI clients the matching certificate options. See [Kubernetes API Defaults](security-and-compat.md#kubernetes-api-defaults).

Running tachyk as a tenant workload on Cozystack KubeVirt virtual machines is officially supported. This page records a live test on Cozystack v1.8.1, including limitations and failed tests. Support is available on main and in the next release; the tested build includes the linux-ns pod network namespace fix, which is not included in a release yet; coming in v0.6.0. Running Cozystack itself on tachyk was not tested.

tachyk runs anywhere: any cloud, on-premises, bare metal, edge, or air-gapped. Cozystack is one virtualization platform that can host the Linux VMs used by a tachyk cluster.

## Tested versions

| Component | Version |
| --- | --- |
| Cozystack | v1.8.1, variant isp-full-generic |
| Host Kubernetes | k3s v1.37.4+k3s1 |
| Host OS | Ubuntu 24.04.5 LTS, real KVM |
| tachyk | development build from main with the linux-ns pod network namespace fix ([#130](https://github.com/tachyk/tachyk/pull/130)) |
| tachyk Kubernetes API | v1.38.0-tachyk |
| Velero | 1.18.1 |
| Test date | 2026-12-29 |

The cluster was one bare-metal node. Features that need a second node, such as live migration, could not complete there.

## Supported mode

Install tachyk on Cozystack `VMInstance` guests, one control plane and one or more workers, in the same tenant namespace.

- Control plane: `tachyk serve --listen 0.0.0.0:7443 --k8s-http 0.0.0.0:6443 --scheduler --rbac --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt`
- Worker: `tachyk join --url <control-plane>:7443`
- Overlay: `--overlay-mode vxlan --overlay-interface <guest NIC>`

Earlier builds mounted PVC volumes only with the OCI runtime (`--runtime oci`); later builds also bind-mount PVC-backed local volumes with the linux-ns runtime.

A blank extra disk is created with `source.upload: {}`. An empty image name is rejected by the VMDisk schema. Upload the disk through a CDI upload token. The guest sees the disk only after the VM is stopped and started.

## Feature matrix

| Feature | Result | Evidence |
| --- | --- | --- |
| Tenant VMs for tachyk | Works | One control plane and one worker in `tenant-root` became Ready. `GET /version` returned `v1.38.0-tachyk`. `tachyk doctor` reported 14 pass, 1 warn, 0 fail, 1 skip. |
| Tenant isolation | Works | Child tenants `alpha` and `beta` were created. The alpha VM could not ping the beta VM `10.42.0.xxx` or the root control plane `10.42.0.xxx`, and TCP/22 to beta was blocked. Internet TCP/443 stayed reachable. Same-tenant control plane to worker ping succeeded. |
| VM stop and start | Works | The alpha VM went Halted to Stopped, then Always to Running, and kept `10.42.0.xxx`. |
| VM disk resize | Works with limitations | The alpha disk PVC grew from 12Gi to 14Gi and the guest disk became 15033327616 bytes. The guest filesystem did not grow automatically and must be expanded separately in the guest. |
| Extra LINSTOR disk | Works with limitations | A blank uploaded disk bound as 8Gi RWX. It appeared in the guest as `vdb` only after the VM was stopped and started; hotplug did not work. The disk was formatted ext4 and used for the tachyk data directory. The mount did not survive a later VM restart and had to be mounted again. |
| Local persistent volumes on the extra disk | Works with limitations | With `tachyk serve --local-storage-path` and the OCI runtime, PVC `data2` bound under that path and the file contained `tachyk-local-pv`. Passing the path only to the agent left volumes under the default directory, because local volumes are provisioned by the control plane and the agent flag only creates directories; set `--local-storage-path` on `tachyk serve`. In the tested build, linux-ns did not mount the volume into the container; later builds bind-mount PVC-backed local volumes for linux-ns as well. |
| linux-ns pod network namespace | Fixed | Before the fix, linux-ns workloads stayed in the host network namespace. After the fix, the workload netns matched the pod netns and `curl` to the pod IP returned HTTP 200. |
| LINSTOR snapshots | Works with limitations | `VirtualMachineSnapshot` `tachyk-w1-snap` succeeded and was ready to use. It was crash-consistent because the guest agent was absent. |
| Live migration | Not verified | Migration of `tachyk-cp1` stayed in Scheduling. The target was unschedulable because of pod anti-affinity rules on the single test node, so live migration could not be completed or verified. |
| Kube-OVN VPC | Works with limitations | The VPC subnet became Ready. The attachment name must be the NetworkAttachmentDefinition name `subnet-c861f2fc`. The guest secondary NIC was down and had no DHCP client, so addresses were assigned manually (`10.90.0.xxx` and `10.90.0.xxx`); ping between them then succeeded. A child tenant cannot attach a NetworkAttachmentDefinition that lives in `tenant-root`. |
| MTU | Works with limitations | VM and VPC NICs used MTU 1400. The tachyk VXLAN overlay `tachyk-vxlan0` on Kube-OVN used MTU 1350. A 1350-byte don't-fragment ping to a remote pod succeeded; a larger probe failed with `message too long, mtu=1350`. |
| TCPBalancer | Works with limitations | TCPBalancer `tachyk-api` became Ready. From the control-plane VM, HTTP and HTTPS `/version` through service `10.43.16.xxx` returned `v1.38.0-tachyk`. The LoadBalancer external IP stayed pending because no MetalLB address pool was configured. |
| Tenant ingress | Works with limitations | Creating an Ingress initially timed out at the ingress admission webhook. The `world` deny on admission port 8443 was removed temporarily, Ingress `tachyk-ingress` was created, and the deny policy was restored. `GET /version` through the ingress returned HTTP 200 and `v1.38.0-tachyk`. This workaround briefly removes the platform's deny rule and should not be left in place. |
| SeaweedFS S3 backup and restore | Works with limitations | Backup to the tenant bucket succeeded through a local proxy that preserved the Host header and terminated TLS. Direct HTTPS failed in the tested build because the tachyk S3 client used only rustls webpki roots and had no custom CA option. Later builds trust the operating system trust store and accept `--s3-ca-file` / `--s3-backup-ca-file` for a private CA PEM bundle, so a TLS proxy is no longer required. Direct HTTP failed because the server expects HTTPS. Restore wrote 4 files, and SPIFFE file hashes matched. The live WAL continued after the backup, so the full WAL hash differed while the first 4096 bytes matched. |
| Managed Postgres | Works | An earlier `No route to host` from the tachyk VM happened while `postgres-appdb-rw` had no endpoints and initialization was still running. Later, TCP to `10.43.224.xxx:5432` succeeded and SQL as the application user inserted and selected a probe row. The generated account secret did not authenticate; a newly minted password worked after role reconciliation. |
| Managed Redis | Works | From the tachyk VM, Redis returned PONG and `SET`/`GET` of a probe key through `10.43.205.xxx`. |
| VictoriaMetrics scrape | Partial | A `VMStaticScrape` for the control-plane metrics endpoint was applied. vmagent reported the target up with 142 samples. Stored series for job `tachyk` were not found while the remote-write queue still held hundreds of megabytes after monitoring restarts. Grafana was not Ready. The monitoring Helm release also failed because the ingress admission webhook timed out. |
| Tenant ingress admission webhook | Platform caveat | Monitoring and SeaweedFS Helm releases failed with `failed calling webhook "validate.nginx.ingress.kubernetes.io" ... context deadline exceeded`. `CiliumClusterwideNetworkPolicy` `ingress-nginx-admission-webhook-*` denies `world` to the admission port 8443. The k3s API server runs on the host, so its webhook calls are treated as world traffic. Host TCP to 8443 was closed while 10254 stayed open. Removing the world deny made host TCP to 8443 open. The policy controller restored the deny, and the port closed again. This is not a tachyk bug. |
| Velero backup | Works with limitations | Backup storage was unavailable until the internal SeaweedFS URL was used and `insecureSkipTLSVerify` was set, because the private CA was not trusted. Backup `tachyk-root-vms` finished `PartiallyFailed` with 6 errors. The errors were unbound PVCs, including monitoring volumes that requested missing StorageClass `replicated` and a SeaweedFS volume that could not schedule on one node. VM objects and VM disk snapshots were included. |
| Velero restore | Failed | A restore mapped into a new namespace failed until that namespace existed, because Velero cannot set the immutable namespace host label. Restore `tachyk-vm-restore` then completed with 151 items. The restored VMInstance objects stayed not Ready because Cozystack's restore hooks failed: their Helm uninstall ran `volume-ungroup` against namespace `tenant-root`, and listing persistent volume claims there was forbidden for the service account in `tenant-velero-restore2`. See [Velero restore details](#velero-restore-details). |
| VPN | Failed | The VPN application `tachyk-vpn` became Ready and ran Outline Shadowsocks. Outline is a client proxy and does not provide a network path between tachyk nodes. No users were configured, the server logged `access_keys=0 listeners=0`, and TCP to the service port was refused. The LoadBalancer external IP stayed pending. |
| Terraform module | Not applicable | Cozystack VM disks and VM instances are custom resources. No Cozystack-specific Terraform module was added. |

## Velero restore details

The restored VMs reached Running only after missing instance-type and preference revision names were cleared, static OVN addresses were removed, and the VPC attachment was dropped. Guest SSH and the tachyk API still did not answer at first. The guest netplan pins the original NIC MAC address, while the restored worker NIC received a different MAC, so its interface stayed down. A clone of the restored control-plane disk kept the original guest MAC, but the restored launcher pod was assigned a different Kube-OVN MAC, so port security dropped guest traffic.

After the netplan MAC match was removed and the clone NIC MAC was set to the pod MAC, SSH to the clone succeeded. Starting the restored tachyk binary against `/var/lib/tachyk` returned `GET /version` `v1.38.0-tachyk`, and `tachyk doctor` reported 12 pass, 3 warn, 0 fail, 1 skip. Offline inspection of the restored control-plane disk showed hostname `tachyk-cp1` and the fixed tachyk binary. The restored data disk kept the tachyk data directory and the local persistent volume. Later, VMDisk reconciliation started fresh image imports and replaced the restored disks. A restore into a new namespace also copied platform objects, including the ingress controller, out of `tenant-root`. Velero restore of tachyk VMs therefore did not produce a working cluster without manual changes.

## Catalog applications

The live catalog listed 28 application definitions. Postgres, Redis, and the SeaweedFS bucket application are covered above. The additional applications initially used the smallest resource presets, which caused out-of-memory kills in several of them. Their presets were changed to the catalog defaults afterwards. The single test host also had high I/O pressure.

| Application | Result | Evidence |
| --- | --- | --- |
| Valkey | Works | Authenticated `AUTH`, `SET`, `GET`, and `DEL` succeeded from the tachyk control-plane VM. |
| ClickHouse | Failed | HTTP `/ping` from the tachyk control-plane VM initially returned `Ok.` The pod was later killed for running out of memory on the smallest resource preset, entered `CrashLoopBackOff`, and its services had no endpoints. |
| MariaDB | Partial | The service was reachable from the tachyk control-plane VM, but the internal endpoint replied that this host is not allowed to connect. The pod was not Ready and had terminated with exit code 137. No database operation was verified. |
| MongoDB | Failed | A TCP connection opened once, but the pod repeatedly entered `CrashLoopBackOff` after being killed for running out of memory. No database operation was verified. |
| RabbitMQ | Failed | Helm reported a successful installation, but the server repeatedly entered `CrashLoopBackOff` after being killed for running out of memory. Its services had no endpoints. |
| Harbor | Failed | The Helm installation failed when the ingress admission webhook `validate.nginx.ingress.kubernetes.io` could not be called. |
| FoundationDB | Failed | All eight pods were running, but TCP connections from the tachyk control-plane VM to ports 4500 and 4501 were refused. No database operation was verified. |
| Qdrant | Failed | The Helm installation timed out. |
| Kafka and OpenSearch | Failed | Helm reported successful installations, but the pods were not Ready. Kafka broker pods restarted and refused connections; the OpenSearch bootstrap pod was in `CrashLoopBackOff`. |
| Managed Kubernetes | Failed | Helm reported a successful installation, but several pods were in an error state or not Ready, including the kube-csi controller and cluster autoscaler. |
| NATS and OpenBao | Not verified | Helm release operations were still running at the time of the check. |
| etcd | Not tested | No test result was recorded. |
| Info | Not verified | The application became Ready; no further use was tested. |
| ComputePlane and KubernetesNodes | Not tested | ComputePlane is an alternative compute plane; the tested VMs used KubeVirt. KubernetesNodes is a worker pool for the alternative managed Kubernetes application. |

## Installation caveats on generic k3s

CDI block import needs containerd `device_ownership_from_security_context`. On k3s this was enabled with `nonroot-devices: true`.

A Cilium policy that denied world traffic to the Kube-OVN webhook blocked CDI imports until that deny was removed. That is a platform install issue, not a tachyk bug.

On this single-node install, StorageClass `replicated` was absent. Monitoring log storage stayed Pending until a `replicated` class was created with LINSTOR placement count 1.

## Recommendation

Use tachyk on Cozystack tenant VMs with the OCI runtime, an extra LINSTOR disk for the data directory, and the linux-ns network namespace fix. Treat live migration, external LoadBalancer addresses, private-CA S3 without a TLS proxy, and Velero restore of the VMInstance objects as limited on a single-node generic k3s install. A restored guest can answer SSH and the tachyk API after its NIC MAC matches the Kube-OVN pod MAC and the guest netplan no longer pins the original MAC.
