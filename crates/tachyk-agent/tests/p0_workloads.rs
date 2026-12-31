use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tachyk_agent::csi::{
    AccessMode, LOCAL_PATH_CSI_DRIVER, LocalPathCsiDriver, PersistentVolume, PersistentVolumeClaim,
    ReclaimPolicy, VolumeManager, VolumePhase,
};
use tachyk_agent::probes::{
    HttpScheme, InitContainerSpec, PodProbeConfig, PodReadinessRegistry, ProbeAction, ProbeRunner,
    ProbeSpec, run_init_containers,
};
use tachyk_agent::streams::{
    ExecRequest, LogQuery, LogStreamKind, PodExecSession, PodLogBuffer, PortForwardTunnel,
};
use tachyk_agent::volumes::{
    EmptyDirMedium, HostPathType, KeyToPath, VolumeMount, VolumeMounter, VolumeSource, VolumeSpec,
};
use tachyk_scheduler::RestartPolicy;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

#[tokio::test]
async fn p0_volumes_and_csi_integration() {
    let tmp = tempdir().unwrap();
    let mounter = VolumeMounter::new(tmp.path().join("pod-vols"))
        .with_allowed_host_prefixes(vec![tmp.path().to_path_buf()]);

    // 1. emptyDir + configMap + secret + hostPath
    let empty_spec = VolumeSpec {
        name: "scratch".to_string(),
        source: VolumeSource::EmptyDir {
            medium: EmptyDirMedium::Memory,
            size_limit_bytes: Some(4096),
        },
    };
    let empty_mount = VolumeMount {
        name: "scratch".to_string(),
        mount_path: PathBuf::from("/tmp/scratch"),
        sub_path: None,
        read_only: false,
    };
    let prep_empty = mounter
        .prepare_volume("pod-int-1", &empty_spec, &empty_mount)
        .unwrap();
    fs::write(prep_empty.host_path.join("state.txt"), b"ok").unwrap();
    assert_eq!(mounter.check_size_limit(&prep_empty).unwrap(), 2);

    let mut cm_data = BTreeMap::new();
    cm_data.insert("config.toml".to_string(), "workers = 4\n".to_string());
    let cm_spec = VolumeSpec {
        name: "cfg".to_string(),
        source: VolumeSource::ConfigMap {
            name: "app-cfg".to_string(),
            items: vec![KeyToPath {
                key: "config.toml".to_string(),
                path: "config.toml".to_string(),
                mode: Some(0o644),
            }],
            default_mode: 0o644,
            optional: false,
            data: cm_data,
        },
    };
    let cm_mount = VolumeMount {
        name: "cfg".to_string(),
        mount_path: PathBuf::from("/etc/app"),
        sub_path: None,
        read_only: true,
    };
    let prep_cm = mounter
        .prepare_volume("pod-int-1", &cm_spec, &cm_mount)
        .unwrap();
    assert_eq!(
        fs::read_to_string(prep_cm.host_path.join("config.toml")).unwrap(),
        "workers = 4\n"
    );

    let mut sec_data = BTreeMap::new();
    sec_data.insert("db.pass".to_string(), b"hunter2".to_vec());
    let sec_spec = VolumeSpec {
        name: "db-secret".to_string(),
        source: VolumeSource::Secret {
            secret_name: "db-secret".to_string(),
            items: vec![],
            default_mode: 0o400,
            optional: false,
            data: sec_data,
        },
    };
    let sec_mount = VolumeMount {
        name: "db-secret".to_string(),
        mount_path: PathBuf::from("/run/secrets"),
        sub_path: None,
        read_only: true,
    };
    let prep_sec = mounter
        .prepare_volume("pod-int-1", &sec_spec, &sec_mount)
        .unwrap();
    assert_eq!(
        fs::read(prep_sec.host_path.join("db.pass")).unwrap(),
        b"hunter2"
    );

    let hp_dir = tmp.path().join("shared-host");
    let hp_spec = VolumeSpec {
        name: "host-data".to_string(),
        source: VolumeSource::HostPath {
            path: hp_dir.clone(),
            path_type: HostPathType::DirectoryOrCreate,
        },
    };
    let hp_mount = VolumeMount {
        name: "host-data".to_string(),
        mount_path: PathBuf::from("/data"),
        sub_path: None,
        read_only: false,
    };
    let prep_hp = mounter
        .prepare_volume("pod-int-1", &hp_spec, &hp_mount)
        .unwrap();
    assert_eq!(prep_hp.host_path, hp_dir);

    // 2. Local-path CSI PV/PVC lifecycle
    let driver = Arc::new(LocalPathCsiDriver::new(tmp.path().join("csi-backing")).unwrap());
    let mgr = VolumeManager::new(tmp.path().join("csi-mgr")).unwrap();
    mgr.register_driver(driver).await;
    mgr.register_pv(PersistentVolume {
        name: "pv-int".to_string(),
        capacity_bytes: 10 * 1024 * 1024,
        access_modes: vec![AccessMode::ReadWriteOnce],
        reclaim_policy: ReclaimPolicy::Retain,
        storage_class: "standard".to_string(),
        csi_driver: LOCAL_PATH_CSI_DRIVER.to_string(),
        volume_handle: "handle-int".to_string(),
        volume_attributes: BTreeMap::new(),
        phase: VolumePhase::Available,
        claim_ref: None,
    })
    .await;
    mgr.bind_pvc(PersistentVolumeClaim {
        namespace: "prod".to_string(),
        name: "app-pvc".to_string(),
        requested_bytes: 1024 * 1024,
        access_modes: vec![AccessMode::ReadWriteOnce],
        storage_class: "standard".to_string(),
        volume_name: None,
        phase: VolumePhase::Available,
    })
    .await
    .unwrap();

    let mounted = mgr
        .mount_pvc_for_pod("pod-int-1", "prod", "app-pvc", false)
        .await
        .unwrap();
    fs::write(mounted.join("checkpoint"), b"v1").unwrap();
    mgr.unmount_pvc_for_pod("pod-int-1", "prod", "app-pvc")
        .await
        .unwrap();

    let remounted = mgr
        .mount_pvc_for_pod("pod-int-2", "prod", "app-pvc", true)
        .await
        .unwrap();
    assert_eq!(fs::read(remounted.join("checkpoint")).unwrap(), b"v1");
    mgr.unmount_pvc_for_pod("pod-int-2", "prod", "app-pvc")
        .await
        .unwrap();
    mounter.cleanup_pod_volumes("pod-int-1").unwrap();
}

#[tokio::test]
async fn p0_init_containers_probes_and_streaming_integration() {
    let tmp = tempdir().unwrap();
    let marker = tmp.path().join("init-done");
    let marker_str = marker.display().to_string();

    // 1. initContainer retries once on failure under OnFailure policy and succeeds on attempt 2.
    let attempt_file = tmp.path().join("attempt");
    let attempt_str = attempt_file.display().to_string();
    let inits = vec![InitContainerSpec {
        name: "migrate".to_string(),
        command: vec!["/bin/sh".to_string()],
        args: vec![
            "-c".to_string(),
            format!(
                "if [ ! -f {attempt_str} ]; then touch {attempt_str}; exit 1; fi; echo ok > {marker_str}"
            ),
        ],
        env: BTreeMap::new(),
        working_dir: None,
        timeout_secs: Some(5),
    }];
    let (_ctx, mut crx) = watch::channel(false);
    let init_res = run_init_containers(&inits, RestartPolicy::OnFailure, 2, &mut crx)
        .await
        .unwrap();
    assert_eq!(init_res[0].attempts, 2);
    assert!(marker.exists());

    // 2. Live HTTP readiness probe + port-forward to the same loopback endpoint.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nready")
                    .await;
            });
        }
    });

    let cfg = PodProbeConfig {
        startup: None,
        liveness: None,
        readiness: Some(
            ProbeSpec::new(ProbeAction::HttpGet {
                host: "127.0.0.1".to_string(),
                port: target_addr.port(),
                path: "/healthz".to_string(),
                scheme: HttpScheme::Http,
                headers: BTreeMap::new(),
                tls: Default::default(),
            })
            .with_timings(
                Duration::from_millis(5),
                Duration::from_millis(15),
                Duration::from_millis(200),
            ),
        ),
    };
    let registry = PodReadinessRegistry::new();
    let state = registry.register("pods/default/api", &cfg).await;
    let (probe_cancel_tx, probe_cancel_rx) = watch::channel(false);
    let probe_task = ProbeRunner::spawn(cfg, Arc::clone(&state), probe_cancel_rx);

    let mut sub = state.subscribe();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !sub.borrow().ready {
            sub.changed().await.unwrap();
        }
    })
    .await
    .unwrap();

    // 3. Port-forward through loopback to the ready HTTP pod endpoint.
    let (pf_cancel_tx, pf_cancel_rx) = watch::channel(false);
    let forwarder =
        PortForwardTunnel::bind_local("127.0.0.1:0".parse().unwrap(), target_addr, pf_cancel_rx)
            .await
            .unwrap();
    let mut client = TcpStream::connect(forwarder.local_addr()).await.unwrap();
    client
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut resp = vec![0u8; 128];
    let n = client.read(&mut resp).await.unwrap();
    assert!(String::from_utf8_lossy(&resp[..n]).contains("200 OK"));

    // 4. Exec + log buffer follow.
    let logs = PodLogBuffer::new(16, 4096);
    let (_snap, mut log_rx) = logs.follow(&LogQuery {
        tail_lines: None,
        since_seconds: None,
        since_time_ns: None,
        timestamps: true,
        follow: true,
    });
    let exec = PodExecSession::spawn(ExecRequest::new(vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "echo exec-line".to_string(),
    ]))
    .unwrap()
    .wait_collect()
    .await;
    assert_eq!(exec.exit_code, 0);
    logs.push(
        LogStreamKind::Stdout,
        String::from_utf8_lossy(&exec.stdout).trim(),
    );
    let got = tokio::time::timeout(Duration::from_secs(1), log_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.line, "exec-line");

    let _ = pf_cancel_tx.send(true);
    let _ = probe_cancel_tx.send(true);
    forwarder.join().await;
    let _ = probe_task.await;
    srv.abort();
}
