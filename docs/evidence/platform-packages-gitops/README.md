# Platform package live GitOps recording

Date: 2026-12-31

Live terminal recordings of tachyk platform packages reconciled by Argo CD and by Flux on tachyk clusters. Public IPv4 addresses are masked. The MP4 files are silent renders of the asciinema recordings. Idle gaps longer than 6 seconds are shortened in the MP4 files.

The recorded changes were merged into main in [pull request #201](https://github.com/tachyk/tachyk/pull/201) as commit `e60c242d9278c287bb152a6e5340780e7dc18bd4`. For the platform package guide, see [Versioned Platform Packages](../../platform-packages.md).

## Versions

- tachyk CLI: 0.5.0, built from pull request commit `2bf0ee7b` (binary sha256 `1f3f4476d4469792b883b0f70671e2fa3ca3e7c0d600c6c8d5bdd6ac0795c1b0`)
- Argo CD: v3.6.2
- Flux CLI: 2.10.2
- Kubernetes client: v1.38.0
- Platform package 1.0.0: kube-prometheus-stack 95.0.0, loki 7.7.0, kyverno 3.9.0
- Platform package 1.1.0: kube-prometheus-stack 96.11.0, loki 7.8.0, kyverno 3.10.0 (Kyverno v1.20.0)

## Files

- `argocd-platform-packages.cast` and `argocd-platform-packages.mp4`
- `flux-platform-packages.cast` and `flux-platform-packages.mp4`
- `argocd-platform-packages.txt` and `flux-platform-packages.txt`: plain transcripts

Each combined recording is the demo run, followed by a short final-status capture taken after the controllers settled.

## Commands shown

Argo CD:

```sh
tachyk --version
kubectl get nodes
kubectl -n argocd get pods
tachyk platform catalog
tachyk platform validate --config tachyk-platform.yaml
tachyk platform upgrade --config tachyk-platform.yaml --to-version 1.1.0 --dry-run
tachyk platform upgrade --config tachyk-platform.yaml --to-version 1.1.0 --output gitops
git commit -am "Upgrade platform package to 1.1.0"
git push /root/platform.git main
kubectl -n argocd get applications
kubectl -n monitoring scale deployment production-monitoring-grafana --replicas=3
```

Flux:

```sh
tachyk --version
kubectl get nodes
flux --version
flux get sources git -A
flux get kustomizations -A
flux get helmreleases -A
tachyk platform upgrade --config tachyk-platform.yaml --to-version 1.1.0 --dry-run
tachyk platform upgrade --config tachyk-platform.yaml --to-version 1.1.0 --output gitops
git commit -am "Upgrade platform package to 1.1.0"
git push /root/platform.git main
kubectl -n flux-system patch helmrelease production-monitoring --type=merge -p '{"spec":{"driftDetection":{"mode":"enabled"}}}'
kubectl -n monitoring scale deployment monitoring-production-monitoring-grafana --replicas=3
```

## Results

Argo CD, lab Git commit `d47f599` (package 1.0.0) then `e691185` (package 1.1.0):

- Package 1.0.0: all 7 applications Synced and Healthy.
- Upgrade to 1.1.0: logging 7.8.0, monitoring 96.11.0, policies 3.10.0, Kyverno images v1.20.0.
- At the step 7 snapshot, `production-policy-rules` was Synced and Degraded while policy status settled.
- Drift: Grafana scaled to 3 replicas outside Git (shown as 1/3), then Argo CD self-heal restored 1 replica.
- At the end of the demo segment, `production-monitoring` was OutOfSync while self-heal finished.
- Final status capture: all 7 applications Synced and Healthy, Grafana 1/1, workloads Running.

Flux, lab Git commit `66620a0` (package 1.0.0) then `2863fa7` (package 1.1.0):

- Package 1.0.0: GitRepository, both Kustomizations, and logging, monitoring, and policies HelmReleases Ready.
- Upgrade to 1.1.0: HelmReleases Ready on loki 7.8.0, kube-prometheus-stack 96.11.0, and kyverno 3.10.0. Kyverno images v1.20.0.
- Drift: drift detection was enabled on the monitoring HelmRelease, Grafana was scaled to 3 replicas (shown as 1/3), and Flux restored 1 replica. Drift detection was then removed because the monitoring admission webhook configurations otherwise kept the HelmRelease in "correcting cluster drift".
- Final status capture: both Kustomizations and all three HelmReleases Ready, Grafana 1/1, workloads Running.

## Lab notes

The clusters use a lab Git remote on the node. Kyverno reports and background controllers were given read access to pods, apps, and batch resources with a lab ClusterRole binding, because tachyk does not aggregate ClusterRoles.
