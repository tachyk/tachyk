use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use tachyk_agent::composefs::{
    ComposefsError, EROFS_BLOCK_SIZE, EROFS_SUPER_MAGIC_V1, FS_VERITY_BLOCK_SIZE, ImageStoreMode,
    ObjectStore, build_composefs_image, compute_fsverity_digest_userspace, enable_fsverity,
    image_store_metrics_snapshot, load_composefs_image, probe_composefs_capabilities,
    probe_fsverity_supported, validate_erofs_image, verify_composefs_image,
};
use tachyk_agent::metrics::{MetricsRegistry, render_agent_prometheus};
use tachyk_agent::runtime::{
    prepare_pod_rootfs, unmount_overlay_rootfs, write_oci_config_with_template_and_store,
};
use tachyk_scheduler::{Pod, PodRuntimeSpec};
use tempfile::TempDir;

fn dummy_pod(name: &str, rootfs: &std::path::Path) -> Pod {
    let mut env = BTreeMap::new();
    env.insert(
        "TACHYK_ROOTFS".to_string(),
        rootfs.to_string_lossy().into_owned(),
    );
    Pod {
        namespace: "default".to_string(),
        name: name.to_string(),
        node_name: Some("node-cfs".to_string()),
        cpu_millis: 100,
        mem_mib: 64,
        runtime_spec: PodRuntimeSpec {
            command: vec!["/bin/sh".to_string()],
            args: vec!["-c".to_string(), "echo ok".to_string()],
            env,
            ..PodRuntimeSpec::default()
        },
        ..Pod::default()
    }
}

#[test]
fn cross_image_content_addressed_deduplication_and_metrics() {
    let tmp = TempDir::new().unwrap();
    let store = ObjectStore::open(tmp.path().join("composefs")).unwrap();

    let shared_libc = vec![0x7Fu8; 32 * 1024];
    let shared_busybox = vec![0x42u8; 48 * 1024];

    // Build image 1: alpine-web
    let img1_root = tmp.path().join("alpine-web");
    fs::create_dir_all(img1_root.join("lib")).unwrap();
    fs::create_dir_all(img1_root.join("bin")).unwrap();
    fs::create_dir_all(img1_root.join("etc")).unwrap();
    fs::write(img1_root.join("lib/libc.so"), &shared_libc).unwrap();
    fs::write(img1_root.join("bin/busybox"), &shared_busybox).unwrap();
    fs::write(img1_root.join("etc/app.conf"), b"role=web\n").unwrap();

    // Build image 2: alpine-worker (shares libc.so and busybox, differs only in app.conf)
    let img2_root = tmp.path().join("alpine-worker");
    fs::create_dir_all(img2_root.join("lib")).unwrap();
    fs::create_dir_all(img2_root.join("bin")).unwrap();
    fs::create_dir_all(img2_root.join("etc")).unwrap();
    fs::write(img2_root.join("lib/libc.so"), &shared_libc).unwrap();
    fs::write(img2_root.join("bin/busybox"), &shared_busybox).unwrap();
    fs::write(img2_root.join("etc/app.conf"), b"role=worker\n").unwrap();

    let before = image_store_metrics_snapshot();

    let cfs1 = build_composefs_image(&img1_root, &store, "alpine_web_v1").unwrap();
    assert_eq!(cfs1.manifest.total_files, 3);
    assert_eq!(cfs1.manifest.deduplicated_files, 0);
    assert_eq!(store.object_count().unwrap(), 3);

    let cfs2 = build_composefs_image(&img2_root, &store, "alpine_worker_v1").unwrap();
    assert_eq!(cfs2.manifest.total_files, 3);
    assert_eq!(cfs2.manifest.deduplicated_files, 2);
    assert_eq!(
        cfs2.manifest.deduplicated_bytes,
        (shared_libc.len() + shared_busybox.len()) as u64
    );
    // Only 1 new unique object (worker's app.conf) was added: 3 + 1 = 4 total objects.
    assert_eq!(store.object_count().unwrap(), 4);

    let after = image_store_metrics_snapshot();
    assert!(after.objects_ingested_total >= before.objects_ingested_total + 4);
    assert!(after.dedup_hits_total >= before.dedup_hits_total + 2);
    assert!(
        after.dedup_saved_bytes_total
            >= before.dedup_saved_bytes_total + (shared_libc.len() + shared_busybox.len()) as u64
    );

    verify_composefs_image(&cfs1, &store).unwrap();
    verify_composefs_image(&cfs2, &store).unwrap();

    // Reload persisted image from disk and re-verify.
    let reloaded = load_composefs_image(&store, "alpine_worker_v1")
        .unwrap()
        .expect("persisted composefs image should reload");
    assert_eq!(
        reloaded.manifest.entries_sha256,
        cfs2.manifest.entries_sha256
    );
    verify_composefs_image(&reloaded, &store).unwrap();
}

#[test]
fn manifest_and_object_tamper_detection() {
    let tmp = TempDir::new().unwrap();
    let store = ObjectStore::open(tmp.path().join("composefs")).unwrap();

    let rootfs = tmp.path().join("img-integrity");
    fs::create_dir_all(rootfs.join("usr/bin")).unwrap();
    fs::write(rootfs.join("usr/bin/svc"), b"binary-v1-payload").unwrap();

    let mut built = build_composefs_image(&rootfs, &store, "svc_v1").unwrap();
    verify_composefs_image(&built, &store).unwrap();

    // 1. Tamper with manifest entries without updating entries_sha256.
    let orig_mode = built.manifest.entries[0].mode;
    built.manifest.entries[0].mode = 0o777;
    assert!(matches!(
        verify_composefs_image(&built, &store),
        Err(ComposefsError::ManifestIntegrity { .. })
    ));
    built.manifest.entries[0].mode = orig_mode;

    // 2. Tamper with EROFS binary on disk.
    let orig_erofs = fs::read(&built.erofs_path).unwrap();
    let mut bad_erofs = orig_erofs.clone();
    let last_idx = bad_erofs.len() - 1;
    bad_erofs[last_idx] ^= 0x55;
    fs::write(&built.erofs_path, &bad_erofs).unwrap();
    assert!(matches!(
        verify_composefs_image(&built, &store),
        Err(ComposefsError::ManifestIntegrity { .. })
    ));
    fs::write(&built.erofs_path, &orig_erofs).unwrap();

    // 3. Corrupt a backing object on disk and confirm verify_composefs_image catches it.
    let obj_digest = built
        .manifest
        .entries
        .iter()
        .find_map(|e| e.sha256.clone())
        .expect("file entry must have sha256");
    let obj_path = store.object_path_for_digest(&obj_digest).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&obj_path, fs::Permissions::from_mode(0o644));
    }
    fs::write(&obj_path, b"corrupted-bytes").unwrap();
    assert!(matches!(
        verify_composefs_image(&built, &store),
        Err(ComposefsError::ObjectCorrupted { .. })
    ));
}

#[test]
fn fsverity_probe_and_graceful_fallback() {
    let tmp = TempDir::new().unwrap();
    let caps = probe_composefs_capabilities(Some(tmp.path()));
    let probed = probe_fsverity_supported(tmp.path());
    assert_eq!(caps.fsverity_supported, probed);

    let sample = tmp.path().join("sample.bin");
    let data = vec![0x3Cu8; 9000];
    fs::write(&sample, &data).unwrap();

    let status = enable_fsverity(&sample);
    let userspace_digest = compute_fsverity_digest_userspace(&data, FS_VERITY_BLOCK_SIZE);
    if let Some(kernel_digest) = status.kernel_digest() {
        // When kernel fs-verity is supported on the test filesystem, our userspace
        // Merkle-tree computation must match the kernel-measured digest byte-for-byte.
        assert_eq!(
            kernel_digest, userspace_digest,
            "userspace fs-verity Merkle digest must match kernel FS_IOC_MEASURE_VERITY"
        );
    } else {
        // Graceful fallback when filesystem/kernel lacks fs-verity.
        assert!(!status.is_kernel_verified());
    }
}

#[test]
fn pod_rootfs_fallback_and_oci_bundle_generation() {
    let tmp = TempDir::new().unwrap();
    let cache_dir = tmp.path().join("oci-cache");
    let image_rootfs = cache_dir.join("alpine_3.20");
    fs::create_dir_all(image_rootfs.join("bin")).unwrap();
    fs::write(image_rootfs.join("bin/sh"), b"#!/bin/sh\n").unwrap();

    // Test Overlayfs mode directly.
    let pod_ov = tmp.path().join("pod-overlay");
    fs::create_dir_all(&pod_ov).unwrap();
    let res_ov = prepare_pod_rootfs(&image_rootfs, &pod_ov, ImageStoreMode::Overlayfs).unwrap();
    assert!(res_ov.root_path.exists());
    if res_ov.mounted_overlay {
        unmount_overlay_rootfs(&res_ov.root_path);
    }

    // Test Auto mode (indexes composefs EROFS image, attempts composefs mount, falls back seamlessly).
    let pod_auto = tmp.path().join("pod-auto");
    fs::create_dir_all(&pod_auto).unwrap();
    let pod = dummy_pod("web-auto", &image_rootfs);
    let prepared = write_oci_config_with_template_and_store(
        tmp.path(),
        &pod_auto,
        "/bin/sh",
        &["-c".to_string(), "echo ok".to_string()],
        "node-cfs",
        &pod,
        ImageStoreMode::Auto,
    )
    .unwrap();
    assert!(prepared.root_path.exists());
    assert!(pod_auto.join("config.json").exists());
    if prepared.mounted_overlay {
        unmount_overlay_rootfs(&prepared.root_path);
    }

    // Confirm composefs EROFS artifact was automatically materialized under oci-cache/composefs/.
    let erofs_path = cache_dir.join("composefs/images/alpine_3.20.erofs");
    assert!(
        erofs_path.exists(),
        "expected EROFS image at {}",
        erofs_path.display()
    );
    let hdr = validate_erofs_image(&fs::read(&erofs_path).unwrap()).unwrap();
    assert_eq!(hdr.magic, EROFS_SUPER_MAGIC_V1);
    assert_eq!(hdr.block_size, EROFS_BLOCK_SIZE);
}

#[test]
fn concurrent_pod_rootfs_preparation_and_object_store_ingestion() {
    let tmp = TempDir::new().unwrap();
    let cache_dir = tmp.path().join("oci-cache");
    let store = Arc::new(ObjectStore::open(cache_dir.join("composefs")).unwrap());

    // Pre-populate a shared rootfs with several files.
    let shared_rootfs = Arc::new(cache_dir.join("shared_app_v1"));
    fs::create_dir_all(shared_rootfs.join("usr/lib")).unwrap();
    fs::create_dir_all(shared_rootfs.join("etc")).unwrap();
    for i in 0..8u8 {
        fs::write(
            shared_rootfs.join(format!("usr/lib/mod_{i}.so")),
            vec![i.wrapping_add(1); 8192],
        )
        .unwrap();
    }
    fs::write(shared_rootfs.join("etc/version"), b"1.0.0\n").unwrap();

    let work_root = Arc::new(tmp.path().join("pods"));
    fs::create_dir_all(work_root.as_ref()).unwrap();

    let mut handles = Vec::new();
    for idx in 0..12 {
        let store_cl = Arc::clone(&store);
        let rootfs_cl = Arc::clone(&shared_rootfs);
        let work_cl = Arc::clone(&work_root);
        handles.push(std::thread::spawn(move || {
            // Concurrently ingest overlapping bytes into the shared ObjectStore.
            let payload = format!("concurrent-shared-blob-{}", idx % 3);
            let res = store_cl.ingest_bytes(payload.as_bytes()).unwrap();
            assert!(store_cl.verify_object(&res.sha256_hex).unwrap());

            // Concurrently prepare per-pod rootfs via Auto composefs/overlayfs driver.
            let pod_dir = work_cl.join(format!("pod-{idx}"));
            fs::create_dir_all(&pod_dir).unwrap();
            let prepared = prepare_pod_rootfs(&rootfs_cl, &pod_dir, ImageStoreMode::Auto).unwrap();
            assert!(prepared.root_path.exists());
            if prepared.mounted_overlay {
                unmount_overlay_rootfs(&prepared.root_path);
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread must not panic");
    }

    // Verify the shared EROFS image and all backing objects are intact after concurrent runs.
    let loaded = load_composefs_image(&store, "shared_app_v1")
        .unwrap()
        .expect("shared_app_v1 composefs image must exist");
    verify_composefs_image(&loaded, &store).unwrap();
    // 9 files from shared_app_v1 + 3 distinct concurrent blobs = 12 unique objects.
    assert_eq!(store.object_count().unwrap(), 12);
}

#[test]
fn prometheus_metrics_expose_composefs_and_image_store_telemetry() {
    let tmp = TempDir::new().unwrap();
    let store = ObjectStore::open(tmp.path().join("composefs")).unwrap();
    let _ = store.ingest_bytes(b"metrics-probe-payload").unwrap();
    let _ = store.ingest_bytes(b"metrics-probe-payload").unwrap();

    let registry = MetricsRegistry::new();
    let rendered = render_agent_prometheus(&registry, None);

    for expected in [
        "tachyk_kernel_feature_enabled{feature=\"erofs\"}",
        "tachyk_kernel_feature_enabled{feature=\"fsverity\"}",
        "tachyk_kernel_feature_enabled{feature=\"composefs\"}",
        "tachyk_image_store_objects_ingested_total",
        "tachyk_image_store_dedup_hits_total",
        "tachyk_image_store_dedup_saved_bytes_total",
        "tachyk_image_store_fsverity_files_total{result=\"verified\"}",
        "tachyk_image_store_fsverity_files_total{result=\"fallback\"}",
        "tachyk_image_store_mounts_total{backend=\"composefs\",result=\"mounted\"}",
        "tachyk_image_store_mounts_total{backend=\"composefs\",result=\"fallback\"}",
        "tachyk_image_store_mounts_total{backend=\"overlayfs\",result=\"mounted\"}",
        "tachyk_image_store_mounts_total{backend=\"overlayfs\",result=\"fallback\"}",
    ] {
        assert!(
            rendered.contains(expected),
            "missing expected Prometheus metric: {expected}"
        );
    }
}
