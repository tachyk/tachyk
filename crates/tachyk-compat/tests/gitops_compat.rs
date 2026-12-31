use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use tachyk_store::{Store, StoreConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::{Duration, timeout};

async fn start_shim() -> (
    tempfile::TempDir,
    SocketAddr,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener(listener, Arc::clone(&store), async {
            let _ = rx.await;
        })
        .await;
    });
    (dir, addr, tx, handle)
}

async fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or("");
    let ct_header = content_type
        .map(|ct| format!("Content-Type: {ct}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{ct_header}Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_part = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body_part)
}

async fn read_until(s: &mut TcpStream, needle: &str, wait_secs: u64) -> String {
    let mut acc = String::new();
    let mut buf = [0u8; 4096];
    let _ = timeout(Duration::from_secs(wait_secs), async {
        while !acc.contains(needle) {
            let n = s.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            acc.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    })
    .await;
    acc
}

fn parse_json(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("invalid json: {e}\nbody: {body}"))
}

#[tokio::test]
async fn argocd_full_reconciliation_lifecycle() {
    let (_dir, addr, shutdown, handle) = start_shim().await;

    // 1. Create argocd namespace
    let ns_body = json!({
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": { "name": "argocd" }
    })
    .to_string();
    let (code, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces",
        Some("application/json"),
        Some(&ns_body),
    )
    .await;
    assert_eq!(code, 201);

    // 2. Install Argo CD CRDs (applications.argoproj.io & appprojects.argoproj.io)
    let app_crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": { "name": "applications.argoproj.io" },
        "spec": {
            "group": "argoproj.io",
            "scope": "Namespaced",
            "names": {
                "plural": "applications",
                "singular": "application",
                "kind": "Application",
                "shortNames": ["app", "apps"]
            },
            "versions": [{
                "name": "v1alpha1",
                "served": true,
                "storage": true,
                "subresources": { "status": {} },
                "schema": {
                    "openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                            "spec": { "type": "object", "x-kubernetes-preserve-unknown-fields": true },
                            "status": { "type": "object", "x-kubernetes-preserve-unknown-fields": true }
                        }
                    }
                }
            }]
        }
    });
    let (code, body) = http_req(
        addr,
        "POST",
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        Some("application/json"),
        Some(&app_crd.to_string()),
    )
    .await;
    assert_eq!(code, 201, "create Application CRD failed: {body}");
    let crd_val = parse_json(&body);
    let conds = crd_val["status"]["conditions"].as_array().unwrap();
    assert!(
        conds
            .iter()
            .any(|c| c["type"] == "Established" && c["status"] == "True"),
        "Application CRD must report Established=True: {body}"
    );
    assert!(
        conds
            .iter()
            .any(|c| c["type"] == "NamesAccepted" && c["status"] == "True"),
        "Application CRD must report NamesAccepted=True: {body}"
    );

    let proj_crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": { "name": "appprojects.argoproj.io" },
        "spec": {
            "group": "argoproj.io",
            "scope": "Namespaced",
            "names": {
                "plural": "appprojects",
                "singular": "appproject",
                "kind": "AppProject",
                "shortNames": ["appproj"]
            },
            "versions": [{
                "name": "v1alpha1",
                "served": true,
                "storage": true,
                "schema": {
                    "openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                            "spec": { "type": "object", "x-kubernetes-preserve-unknown-fields": true }
                        }
                    }
                }
            }]
        }
    });
    let (code, body) = http_req(
        addr,
        "POST",
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        Some("application/json"),
        Some(&proj_crd.to_string()),
    )
    .await;
    assert_eq!(code, 201, "create AppProject CRD failed: {body}");

    // 3. Verify API Discovery endpoints (/apis, /apis/argoproj.io, /apis/argoproj.io/v1alpha1)
    let (code, apis_body) = http_req(addr, "GET", "/apis", None, None).await;
    assert_eq!(code, 200);
    let apis = parse_json(&apis_body);
    assert!(
        apis["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["name"] == "argoproj.io"),
        "/apis must include argoproj.io: {apis_body}"
    );

    let (code, gv_body) = http_req(addr, "GET", "/apis/argoproj.io/v1alpha1", None, None).await;
    assert_eq!(
        code, 200,
        "GET /apis/argoproj.io/v1alpha1 failed: {gv_body}"
    );
    let gv = parse_json(&gv_body);
    let resources = gv["resources"].as_array().unwrap();
    assert!(resources.iter().any(|r| r["name"] == "applications"));
    assert!(resources.iter().any(|r| r["name"] == "applications/status"));
    assert!(resources.iter().any(|r| r["name"] == "appprojects"));

    // 4. Create AppProject and Application via Server-Side Apply (application/apply-patch+yaml)
    let proj_yaml = r#"apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata:
  name: platform
  namespace: argocd
spec:
  description: Core platform apps
  sourceRepos:
    - https://github.com/tachyk/gitops-demo.git
"#;
    let (code, body) = http_req(
        addr,
        "PATCH",
        "/apis/argoproj.io/v1alpha1/namespaces/argocd/appprojects/platform?fieldManager=argocd-application-controller&force=true",
        Some("application/apply-patch+yaml"),
        Some(proj_yaml),
    )
    .await;
    assert_eq!(code, 201, "SSA create AppProject failed: {body}");

    let app_yaml = r#"apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: guestbook
  namespace: argocd
  labels:
    app.kubernetes.io/part-of: gitops
  finalizers:
    - resources-finalizer.argocd.argoproj.io
spec:
  project: platform
  source:
    repoURL: https://github.com/tachyk/gitops-demo.git
    targetRevision: main
    path: guestbook
  destination:
    server: https://kubernetes.default.svc
    namespace: default
"#;
    let (code, body) = http_req(
        addr,
        "PATCH",
        "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/guestbook?fieldManager=argocd-application-controller&force=true",
        Some("application/apply-patch+yaml"),
        Some(app_yaml),
    )
    .await;
    assert_eq!(code, 201, "SSA create Application failed: {body}");
    let app_created = parse_json(&body);
    let rv1 = app_created["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_string();
    let uid1 = app_created["metadata"]["uid"].as_str().unwrap().to_string();
    assert_eq!(app_created["metadata"]["generation"], 1);

    // 5. Open live Watch stream with resourceVersion + allowWatchBookmarks=true
    let mut watch_stream = TcpStream::connect(addr).await.unwrap();
    let watch_req = format!(
        "GET /apis/argoproj.io/v1alpha1/namespaces/argocd/applications?watch=true&resourceVersion={rv1}&allowWatchBookmarks=true HTTP/1.1\r\nHost: localhost\r\n\r\n"
    );
    watch_stream.write_all(watch_req.as_bytes()).await.unwrap();

    // 6. Test /status subresource dryRun=All does not persist
    let dry_status = json!({
        "status": {
            "sync": { "status": "OutOfSync" }
        }
    })
    .to_string();
    let (code, _) = http_req(
        addr,
        "PATCH",
        "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/guestbook/status?dryRun=All",
        Some("application/merge-patch+json"),
        Some(&dry_status),
    )
    .await;
    assert_eq!(code, 200);
    let (code, get_body) = http_req(
        addr,
        "GET",
        "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/guestbook",
        None,
        None,
    )
    .await;
    assert_eq!(code, 200);
    assert!(
        parse_json(&get_body).get("status").is_none(),
        "dryRun=All status patch must not persist"
    );

    // 7. Update Application /status subresource (Synced + Healthy)
    let status_patch = json!({
        "status": {
            "sync": { "status": "Synced", "revision": "abc1234" },
            "health": { "status": "Healthy" },
            "observedGeneration": 1
        }
    })
    .to_string();
    let (code, body) = http_req(
        addr,
        "PATCH",
        "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/guestbook/status?fieldManager=argocd-application-controller&force=true",
        Some("application/apply-patch+json"),
        Some(&status_patch),
    )
    .await;
    assert_eq!(code, 200, "status SSA patch failed: {body}");
    let app_with_status = parse_json(&body);
    assert_eq!(app_with_status["status"]["sync"]["status"], "Synced");
    assert_eq!(app_with_status["status"]["health"]["status"], "Healthy");

    // 8. Simulate drift by another fieldManager: conflict without force, then force=true self-heal
    let drift_yaml = r#"apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: guestbook
  namespace: argocd
spec:
  source:
    targetRevision: hotfix-drift
"#;
    let (code, conflict_body) = http_req(
        addr,
        "PATCH",
        "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/guestbook?fieldManager=manual-kubectl",
        Some("application/apply-patch+yaml"),
        Some(drift_yaml),
    )
    .await;
    assert_eq!(
        code, 409,
        "expected 409 Conflict when manual-kubectl modifies field owned by argocd: {conflict_body}"
    );

    // Force-apply drift as manual-kubectl, then Argo CD reconciles back to v2.0.0
    let (code, _) = http_req(
        addr,
        "PATCH",
        "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/guestbook?fieldManager=manual-kubectl&force=true",
        Some("application/apply-patch+yaml"),
        Some(drift_yaml),
    )
    .await;
    assert_eq!(code, 200);

    let healed_yaml = r#"apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: guestbook
  namespace: argocd
  labels:
    app.kubernetes.io/part-of: gitops
  finalizers:
    - resources-finalizer.argocd.argoproj.io
spec:
  project: platform
  source:
    repoURL: https://github.com/tachyk/gitops-demo.git
    targetRevision: v2.0.0
    path: guestbook
  destination:
    server: https://kubernetes.default.svc
    namespace: default
status:
  sync:
    status: SHOULD_BE_IGNORED_ON_MAIN_RESOURCE
"#;
    let (code, healed_body) = http_req(
        addr,
        "PATCH",
        "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/guestbook?fieldManager=argocd-application-controller&force=true",
        Some("application/apply-patch+yaml"),
        Some(healed_yaml),
    )
    .await;
    assert_eq!(code, 200, "Argo CD self-heal SSA failed: {healed_body}");
    let healed = parse_json(&healed_body);
    assert_eq!(healed["spec"]["source"]["targetRevision"], "v2.0.0");
    assert_eq!(healed["metadata"]["uid"], uid1, "uid must remain immutable");
    assert!(
        healed["metadata"]["generation"].as_i64().unwrap() >= 2,
        "generation must increment on spec change"
    );
    // Crucial: main-resource PATCH must preserve /status subresource!
    assert_eq!(
        healed["status"]["sync"]["status"], "Synced",
        "main-resource SSA must preserve status subresource: {healed_body}"
    );

    // 9. Finalizer-protected deletion: DELETE sets deletionTimestamp but retains object
    let (code, del_body) = http_req(
        addr,
        "DELETE",
        "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/guestbook",
        None,
        None,
    )
    .await;
    assert_eq!(code, 200, "DELETE with finalizer failed: {del_body}");
    let del_val = parse_json(&del_body);
    assert!(
        del_val["metadata"]["deletionTimestamp"].is_string(),
        "deletionTimestamp must be set while finalizer is present"
    );

    let (code, _) = http_req(
        addr,
        "GET",
        "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/guestbook",
        None,
        None,
    )
    .await;
    assert_eq!(code, 200, "object must remain until finalizer is removed");

    // Controller clears finalizers -> object is permanently deleted
    let clear_fin = json!({ "metadata": { "finalizers": [] } }).to_string();
    let (code, _) = http_req(
        addr,
        "PATCH",
        "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/guestbook",
        Some("application/merge-patch+json"),
        Some(&clear_fin),
    )
    .await;
    assert_eq!(code, 200);

    let (code, _) = http_req(
        addr,
        "GET",
        "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/guestbook",
        None,
        None,
    )
    .await;
    assert_eq!(
        code, 404,
        "object must be deleted once finalizers are empty"
    );

    // 10. Verify Watch stream received MODIFIED, DELETED, and BOOKMARK frames
    let watch_out = read_until(&mut watch_stream, r#""type":"DELETED""#, 4).await;
    assert!(
        watch_out.contains(r#""type":"MODIFIED""#),
        "watch stream missing MODIFIED events: {watch_out}"
    );
    assert!(
        watch_out.contains(r#""type":"DELETED""#),
        "watch stream missing DELETED event: {watch_out}"
    );
    // Bookmark frame is emitted periodically or after initial events when allowWatchBookmarks=true
    let watch_with_bm = if watch_out.contains(r#""type":"BOOKMARK""#) {
        watch_out
    } else {
        format!(
            "{watch_out}{}",
            read_until(&mut watch_stream, r#""type":"BOOKMARK""#, 3).await
        )
    };
    assert!(
        watch_with_bm.contains(r#""type":"BOOKMARK""#),
        "watch stream missing BOOKMARK frame: {watch_with_bm}"
    );

    drop(watch_stream);
    let _ = shutdown.send(());
    let _ = handle.await;
}

#[tokio::test]
async fn flux_kustomization_and_helmrelease_reconciliation() {
    let (_dir, addr, shutdown, handle) = start_shim().await;

    // 1. Create flux-system namespace
    let ns_body = json!({
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": { "name": "flux-system" }
    })
    .to_string();
    let (code, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces",
        Some("application/json"),
        Some(&ns_body),
    )
    .await;
    assert_eq!(code, 201);

    // 2. Install Flux CRDs via Server-Side Apply (flux bootstrap style)
    let ks_crd_yaml = r#"apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: kustomizations.kustomize.toolkit.fluxcd.io
spec:
  group: kustomize.toolkit.fluxcd.io
  scope: Namespaced
  names:
    plural: kustomizations
    singular: kustomization
    kind: Kustomization
    shortNames:
      - ks
  versions:
    - name: v1
      served: true
      storage: true
      subresources:
        status: {}
      schema:
        openAPIV3Schema:
          type: object
          properties:
            spec:
              type: object
              x-kubernetes-preserve-unknown-fields: true
            status:
              type: object
              x-kubernetes-preserve-unknown-fields: true
"#;
    let (code, body) = http_req(
        addr,
        "PATCH",
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/kustomizations.kustomize.toolkit.fluxcd.io?fieldManager=flux-client-side-apply&force=true",
        Some("application/apply-patch+yaml"),
        Some(ks_crd_yaml),
    )
    .await;
    assert_eq!(code, 201, "SSA install Kustomization CRD failed: {body}");

    let hr_crd_yaml = r#"apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: helmreleases.helm.toolkit.fluxcd.io
spec:
  group: helm.toolkit.fluxcd.io
  scope: Namespaced
  names:
    plural: helmreleases
    singular: helmrelease
    kind: HelmRelease
    shortNames:
      - hr
  versions:
    - name: v2
      served: true
      storage: true
      subresources:
        status: {}
      schema:
        openAPIV3Schema:
          type: object
          properties:
            spec:
              type: object
              x-kubernetes-preserve-unknown-fields: true
            status:
              type: object
              x-kubernetes-preserve-unknown-fields: true
"#;
    let (code, body) = http_req(
        addr,
        "PATCH",
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/helmreleases.helm.toolkit.fluxcd.io?fieldManager=flux-client-side-apply&force=true",
        Some("application/apply-patch+yaml"),
        Some(hr_crd_yaml),
    )
    .await;
    assert_eq!(code, 201, "SSA install HelmRelease CRD failed: {body}");

    // 3. Verify Flux discovery endpoints
    let (code, ks_gv) = http_req(
        addr,
        "GET",
        "/apis/kustomize.toolkit.fluxcd.io/v1",
        None,
        None,
    )
    .await;
    assert_eq!(code, 200);
    assert!(ks_gv.contains(r#""name":"kustomizations""#));
    assert!(ks_gv.contains(r#""name":"kustomizations/status""#));

    let (code, hr_gv) = http_req(addr, "GET", "/apis/helm.toolkit.fluxcd.io/v2", None, None).await;
    assert_eq!(code, 200);
    assert!(hr_gv.contains(r#""name":"helmreleases""#));

    // 4. Flux kustomize-controller server-side diff (dryRun=All) then real SSA apply
    let ks_yaml = r#"apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata:
  name: apps
  namespace: flux-system
  labels:
    kustomize.toolkit.fluxcd.io/name: apps
    kustomize.toolkit.fluxcd.io/namespace: flux-system
  finalizers:
    - finalizers.fluxcd.io
spec:
  interval: 5m
  path: ./clusters/prod/apps
  prune: true
  sourceRef:
    kind: GitRepository
    name: flux-system
"#;
    let (code, _) = http_req(
        addr,
        "PATCH",
        "/apis/kustomize.toolkit.fluxcd.io/v1/namespaces/flux-system/kustomizations/apps?fieldManager=kustomize-controller&force=true&dryRun=All",
        Some("application/apply-patch+yaml"),
        Some(ks_yaml),
    )
    .await;
    assert_eq!(code, 201, "dryRun=All SSA diff should succeed");

    let (code, _) = http_req(
        addr,
        "GET",
        "/apis/kustomize.toolkit.fluxcd.io/v1/namespaces/flux-system/kustomizations/apps",
        None,
        None,
    )
    .await;
    assert_eq!(code, 404, "dryRun=All SSA must not persist Kustomization");

    let (code, ks_body) = http_req(
        addr,
        "PATCH",
        "/apis/kustomize.toolkit.fluxcd.io/v1/namespaces/flux-system/kustomizations/apps?fieldManager=kustomize-controller&force=true",
        Some("application/apply-patch+yaml"),
        Some(ks_yaml),
    )
    .await;
    assert_eq!(code, 201, "SSA apply Kustomization failed: {ks_body}");

    // 5. Apply HelmRelease + Helm v3 release Secrets (sh.helm.release.v1.*)
    let hr_yaml = r#"apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: podinfo
  namespace: flux-system
  labels:
    kustomize.toolkit.fluxcd.io/name: apps
  finalizers:
    - finalizers.fluxcd.io
spec:
  interval: 5m
  chart:
    spec:
      chart: podinfo
      version: "6.7.0"
      sourceRef:
        kind: HelmRepository
        name: podinfo
"#;
    let (code, hr_body) = http_req(
        addr,
        "PATCH",
        "/apis/helm.toolkit.fluxcd.io/v2/namespaces/flux-system/helmreleases/podinfo?fieldManager=helm-controller&force=true",
        Some("application/apply-patch+yaml"),
        Some(hr_yaml),
    )
    .await;
    assert_eq!(code, 201, "SSA apply HelmRelease failed: {hr_body}");

    // Verify labelSelector and fieldSelector on custom resources
    let (code, list_lbl) = http_req(
        addr,
        "GET",
        "/apis/helm.toolkit.fluxcd.io/v2/namespaces/flux-system/helmreleases?labelSelector=kustomize.toolkit.fluxcd.io/name%3Dapps&fieldSelector=metadata.name%3Dpodinfo",
        None,
        None,
    )
    .await;
    assert_eq!(code, 200);
    let items = parse_json(&list_lbl)["items"].as_array().unwrap().clone();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["metadata"]["name"], "podinfo");

    // Store Helm v3 release Secrets (v1 superseded, v2 deployed)
    for (rev, status_lbl, payload) in [
        ("v1", "superseded", "H4sIAAAAAAAA/0tKzkxJBQAAAP//AQAA//+v"),
        ("v2", "deployed", "H4sIAAAAAAAA/0tKzkxJLVKyUgIAAP//AQAA//9X"),
    ] {
        let secret = json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": format!("sh.helm.release.v1.podinfo.{rev}"),
                "namespace": "flux-system",
                "labels": {
                    "owner": "helm",
                    "name": "podinfo",
                    "status": status_lbl,
                    "version": &rev[1..]
                }
            },
            "type": "helm.sh/release.v1",
            "data": { "release": payload }
        });
        let (code, sb) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/flux-system/secrets",
            Some("application/json"),
            Some(&secret.to_string()),
        )
        .await;
        assert_eq!(code, 201, "create Helm release secret {rev} failed: {sb}");
    }

    let (code, helm_list) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/flux-system/secrets?labelSelector=owner%3Dhelm,name%3Dpodinfo,status%3Ddeployed",
        None,
        None,
    )
    .await;
    assert_eq!(code, 200);
    let helm_items = parse_json(&helm_list)["items"].as_array().unwrap().clone();
    assert_eq!(helm_items.len(), 1);
    assert_eq!(
        helm_items[0]["metadata"]["name"],
        "sh.helm.release.v1.podinfo.v2"
    );
    assert_eq!(helm_items[0]["type"], "helm.sh/release.v1");

    // 6. Update HelmRelease /status subresource and verify spec re-apply preserves status
    let hr_status = json!({
        "status": {
            "observedGeneration": 1,
            "lastAppliedRevision": "6.7.0",
            "conditions": [{
                "type": "Ready",
                "status": "True",
                "reason": "InstallSucceeded"
            }]
        }
    })
    .to_string();
    let (code, _) = http_req(
        addr,
        "PUT",
        "/apis/helm.toolkit.fluxcd.io/v2/namespaces/flux-system/helmreleases/podinfo/status",
        Some("application/json"),
        Some(&hr_status),
    )
    .await;
    assert_eq!(code, 200);

    let hr_updated_yaml = hr_yaml.replace("6.7.0", "6.7.1");
    let (code, hr_reapplied) = http_req(
        addr,
        "PATCH",
        "/apis/helm.toolkit.fluxcd.io/v2/namespaces/flux-system/helmreleases/podinfo?fieldManager=helm-controller&force=true",
        Some("application/apply-patch+yaml"),
        Some(&hr_updated_yaml),
    )
    .await;
    assert_eq!(code, 200);
    let hr_val = parse_json(&hr_reapplied);
    assert_eq!(hr_val["spec"]["chart"]["spec"]["version"], "6.7.1");
    assert_eq!(hr_val["status"]["lastAppliedRevision"], "6.7.0");
    assert_eq!(hr_val["metadata"]["generation"], 2);

    // 7. Flux finalizer deletion lifecycle
    let (code, del_body) = http_req(
        addr,
        "DELETE",
        "/apis/kustomize.toolkit.fluxcd.io/v1/namespaces/flux-system/kustomizations/apps",
        None,
        None,
    )
    .await;
    assert_eq!(code, 200);
    assert!(parse_json(&del_body)["metadata"]["deletionTimestamp"].is_string());

    let clear_fin = json!({ "metadata": { "finalizers": [] } }).to_string();
    let (code, _) = http_req(
        addr,
        "PATCH",
        "/apis/kustomize.toolkit.fluxcd.io/v1/namespaces/flux-system/kustomizations/apps",
        Some("application/merge-patch+json"),
        Some(&clear_fin),
    )
    .await;
    assert_eq!(code, 200);

    let (code, _) = http_req(
        addr,
        "GET",
        "/apis/kustomize.toolkit.fluxcd.io/v1/namespaces/flux-system/kustomizations/apps",
        None,
        None,
    )
    .await;
    assert_eq!(code, 404);

    let _ = shutdown.send(());
    let _ = handle.await;
}

async fn serve_k8s_http_on_listener<F>(
    listener: tokio::net::TcpListener,
    store: std::sync::Arc<tachyk_store::Store>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: std::future::Future<Output = ()>,
{
    let config = tachyk_compat::http_shim::HttpShimConfig {
        auth: None,
        ..tachyk_compat::http_shim::HttpShimConfig::default()
    };
    tachyk_compat::http_shim::serve_k8s_http_on_listener_with_config(
        listener, store, config, shutdown,
    )
    .await
}
