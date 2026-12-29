# Running tachyk on Cozystack

tachyk can run as a tenant workload on Cozystack KubeVirt virtual machines. This page records a live test of that mode. It does not claim that Cozystack itself runs on tachyk; that direction was not tested.

tachyk runs anywhere: any cloud, on-premises, bare metal, edge, or air-gapped. Cozystack is one virtualization platform that can host the Linux VMs used by a tachyk cluster.

## Tested versions

| Component | Version |
| --- | --- |
| Cozystack | v1.8.1, variant isp-full-generic |
| Host Kubernetes | k3s v1.37.4+k3s1 |
| Host OS | Ubuntu 24.04.5 LTS, real KVM |
| tachyk | current main plus the linux-ns pod network namespace fix |
| tachyk Kubernetes API | v1.38.0-tachyk |
| Velero | 1.18.1 |
| Test date | 2026-12-29 |

The cluster was one bare-metal node. Features that need a second node, such as live migration, could not complete there.

## Supported mode

Install tachyk on Cozystack `VMInstance` guests, one control plane and one or more workers, in the same tenant namespace.

- Control plane: `tachyk serve --listen 0.0.0.0:7443 --k8s-http 0.0.0.0:6443 --scheduler`
- Worker: `tachyk join --url <control-plane>:7443`
- Overlay: `--overlay-mode vxlan --overlay-interface <guest NIC>`

Use the OCI runtime (`--runtime oci`) when pods must mount persistent volumes. The linux-ns backend does not mount PVC volume mounts.

A blank extra disk is created with `source.upload: {}`. An empty image name is rejected by the VMDisk schema. Upload the disk through a CDI upload token. The guest sees the disk only after the VM is stopped and started.

## Feature matrix

| Feature | Result | Evidence |
| --- | --- | --- |
| Tenant VMs for tachyk | Works | One control plane and one worker in `tenant-root` became Ready. `GET /version` returned `v1.38.0-tachyk`. `tachyk doctor` reported 14 pass, 1 warn, 0 fail, 1 skip. |
| Tenant isolation | Works | Child tenants `alpha` and `beta` were created. The alpha VM could not ping the beta VM `10.42.0.123` or the root control plane `10.42.0.117`, and TCP/22 to beta was blocked. Internet TCP/443 stayed reachable. Same-tenant control plane to worker ping succeeded. |
| VM stop and start | Works | The alpha VM went Halted to Stopped, then Always to Running, and kept `10.42.0.124`. |
| VM disk resize | Works with caveat | The alpha disk PVC grew from 12Gi to 14Gi and the guest disk became 15033327616 bytes. The guest filesystem was not grown automatically. |
| Extra LINSTOR disk | Works with caveat | A blank uploaded disk bound as 8Gi RWX. It appeared in the guest as `vdb` only after stop and start. This is not hotplug. The disk was formatted ext4 and used for the tachyk data directory. The mount did not survive a later VM restart and had to be mounted again. |
| Local persistent volumes on the extra disk | Works with caveat | With `tachyk serve --local-storage-path` and the OCI runtime, PVC `data2` bound under that path and the file contained `tachyk-local-pv`. Passing the path only to the agent left volumes under the default directory. linux-ns did not mount the volume into the container. |
| linux-ns pod network namespace | Fixed | Before the fix, linux-ns workloads stayed in the host network namespace. After the fix, the workload netns matched the pod netns and `curl` to the pod IP returned HTTP 200. |
| LINSTOR snapshots | Works with caveat | `VirtualMachineSnapshot` `tachyk-w1-snap` succeeded and was ready to use. It was crash-consistent because the guest agent was absent. |
| Live migration | Not supported on this cluster | Migration of `tachyk-cp1` stayed Scheduling. The target was unschedulable: it did not match pod anti-affinity rules on the single node. |
| Kube-OVN VPC | Works with caveat | VPC subnet `10.90.0.0/24` became Ready. The attachment name must be the NetworkAttachmentDefinition name `subnet-c861f2fc`. The guest secondary NIC was down and had no DHCP client, so addresses were assigned manually. Ping between `10.90.0.3` and `10.90.0.2` succeeded. A child tenant cannot attach a NAD that lives in `tenant-root`. |
| MTU | Works with caveat | VM and VPC NICs used MTU 1400. `tachyk-vxlan0` used MTU 1350. A 1350-byte don't-fragment ping to a remote pod succeeded; a larger probe failed with `message too long, mtu=1350`. |
| TCPBalancer | Works with caveat | TCPBalancer `tachyk-api` became Ready. From the control-plane VM, HTTP and HTTPS `/version` through service `10.43.16.239` returned `v1.38.0-tachyk`. The LoadBalancer external IP stayed pending because no MetalLB address pool was configured. |
| SeaweedFS S3 backup and restore | Works with caveat | `tachyk` backup to the tenant bucket succeeded through a local HTTP proxy that preserved the Host header and terminated TLS. Direct HTTPS failed because the tachyk S3 client uses rustls webpki roots and has no custom CA option. Direct HTTP failed because the server expects HTTPS. Restore wrote 4 files. SPIFFE file hashes matched. The live WAL continued after the backup, so the full WAL hash differed while the first 4096 bytes matched. |
| Managed Postgres | Works | An earlier `No route to host` from the tachyk VM happened while `postgres-appdb-rw` had no endpoints and initialization was still running. Later, TCP to `10.43.224.194:5432` succeeded and SQL as the application user inserted and selected a probe row. The generated account secret did not authenticate; a newly minted password worked after role reconciliation. |
| Managed Redis | Works | From the tachyk VM, Redis returned PONG and `SET`/`GET` of a probe key through `10.43.205.75`. |
| VictoriaMetrics scrape | Works with caveat | A `VMStaticScrape` for `10.42.0.117:6443/metrics` was applied. vmagent reported the target up with 142 samples. Stored series for job `tachyk` were not found while the remote-write queue still held hundreds of megabytes after monitoring restarts. Grafana was not Ready. |
| Tenant ingress admission webhook | Platform caveat | Monitoring and SeaweedFS Helm releases failed with `failed calling webhook "validate.nginx.ingress.kubernetes.io" ... context deadline exceeded`. `CiliumClusterwideNetworkPolicy` `ingress-nginx-admission-webhook-*` denies `world` to the admission port 8443. The k3s API server runs on the host, so its webhook calls are treated as world traffic. Host TCP to 8443 was closed while 10254 stayed open. Removing the world deny made host TCP to 8443 open. The policy controller restored the deny, and the port closed again. This is not a tachyk bug. |
| Velero backup | Works with caveat | Backup storage was unavailable until the internal SeaweedFS URL was used and `insecureSkipTLSVerify` was set, because the private CA was not trusted. Backup `tachyk-root-vms` finished `PartiallyFailed` with 6 errors. The errors were unbound PVCs, including monitoring volumes that requested missing StorageClass `replicated` and a SeaweedFS volume that could not schedule on one node. VM objects and VM disk snapshots were included. |
| Velero restore | Works with caveat | A restore mapped into a new namespace failed until that namespace existed, because Velero cannot set the immutable namespace host label. After the namespace was created, restore `tachyk-vm-restore` completed with 151 items and restored both tachyk VMs and their disks. The restored VMs reached Running only after missing instance-type and preference revision names were cleared, static OVN addresses were removed, and the VPC attachment was dropped. The guest netplan pins the original NIC MAC. The restored worker NIC received a different MAC, so its interface stayed down. A clone of the restored control-plane disk kept the original guest MAC, but the restored launcher pod was assigned a different Kube-OVN MAC, so port security dropped guest traffic. After the netplan MAC match was removed and the clone NIC MAC was set to the pod MAC `7a:1f:81:72:14:d7`, SSH opened on `10.42.0.150`. Starting the restored `tachyk-fixed` binary against `/var/lib/tachyk` returned `GET /version` `v1.38.0-tachyk`. The restored VMInstance objects themselves stayed not Ready: their Helm uninstall ran `volume-ungroup` against namespace `tenant-root` and failed with `persistentvolumeclaims is forbidden` for the service account in `tenant-velero-restore2`. Offline inspection of the restored control-plane disk showed hostname `tachyk-cp1` and the fixed tachyk binary. The restored data disk kept UUID `5810eee4-6324-495f-832e-d5bd8a8adb74`, the tachyk data directory, the restore-test directory, and the local PV. Later, restored VMDisk reconciliation started fresh image imports and replaced those restored disks. A restore into a new namespace also copied platform objects, including the ingress controller, out of `tenant-root`. |
| VPN | Works with caveat | The VPN application `tachyk-vpn` became Ready and ran Outline Shadowsocks. It is a client proxy, not a network path for tachyk nodes. No users were configured, the server logged `access_keys=0 listeners=0`, and TCP to the service port was refused. The LoadBalancer external IP stayed pending. |
| Terraform module | Not applicable | Cozystack VM disks and VM instances are custom resources. No Cozystack-specific Terraform module was added. |

## Installation caveats on generic k3s

CDI block import needs containerd `device_ownership_from_security_context`. On k3s this was enabled with `nonroot-devices: true`.

A Cilium policy that denied world traffic to the Kube-OVN webhook blocked CDI imports until that deny was removed. That is a platform install issue, not a tachyk bug.

On this single-node install, StorageClass `replicated` was absent. Monitoring log storage stayed Pending until a `replicated` class was created with LINSTOR placement count 1.

## Recommendation

Use tachyk on Cozystack tenant VMs with the OCI runtime, an extra LINSTOR disk for the data directory, and the linux-ns network namespace fix. Treat live migration, external LoadBalancer addresses, private-CA S3 without a TLS proxy, and Velero restore of the VMInstance objects as limited on a single-node generic k3s install. A restored guest can answer SSH and the tachyk API after its NIC MAC matches the Kube-OVN pod MAC and the guest netplan no longer pins the original MAC.
