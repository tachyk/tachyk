//! End-to-end CLI test for `tachyk cell` subcommands.

use std::process::Command;

#[test]
fn tachyk_cell_cli_lifecycle_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_tachyk");
    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().to_str().unwrap();

    // 1. Create cell alpha (plain HTTP for quick check, and kubeconfig generated).
    let out = Command::new(bin)
        .args([
            "--data-dir",
            data_dir,
            "cell",
            "create",
            "alpha",
            "--no-tls",
            "--idle-timeout",
            "5m",
        ])
        .output()
        .expect("run cell create");
    assert!(
        out.status.success(),
        "cell create failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Cell 'alpha' created"), "{stdout}");

    // 2. List cells in JSON format.
    let out = Command::new(bin)
        .args(["--data-dir", data_dir, "cell", "ls", "--json"])
        .output()
        .expect("run cell ls");
    assert!(out.status.success());
    let list: serde_json::Value = serde_json::from_slice(&out.stdout).expect("parse ls json");
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["name"], "alpha");
    assert_eq!(list[0]["state"], "Running");

    // 3. Sleep & Wake alpha via CLI.
    let out = Command::new(bin)
        .args(["--data-dir", data_dir, "cell", "sleep", "alpha"])
        .output()
        .expect("run cell sleep");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Sleeping"));

    let out = Command::new(bin)
        .args(["--data-dir", data_dir, "cell", "wake", "alpha"])
        .output()
        .expect("run cell wake");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Running"));

    // 4. Snapshot & Clone alpha -> alpha-clone.
    let out = Command::new(bin)
        .args(["--data-dir", data_dir, "cell", "snapshot", "alpha", "s1"])
        .output()
        .expect("run cell snapshot");
    assert!(
        out.status.success(),
        "snapshot stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("alpha@s1"));

    let out = Command::new(bin)
        .args([
            "--data-dir",
            data_dir,
            "cell",
            "clone",
            "alpha@s1",
            "alpha-clone",
        ])
        .output()
        .expect("run cell clone");
    assert!(
        out.status.success(),
        "clone stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("Cell 'alpha-clone' cloned"));

    // 5. Kubeconfig command prints valid YAML.
    let out = Command::new(bin)
        .args(["--data-dir", data_dir, "cell", "kubeconfig", "alpha-clone"])
        .output()
        .expect("run cell kubeconfig");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("tachyk-cell-alpha-clone"));
    let kubeconfig: serde_json::Value =
        serde_saphyr::from_slice(&out.stdout).expect("cell kubeconfig output must be valid YAML");
    assert_eq!(kubeconfig["apiVersion"], "v1");
    assert_eq!(kubeconfig["kind"], "Config");
    assert_eq!(kubeconfig["current-context"], "tachyk-cell-alpha-clone");

    // 6. Cleanly remove both cells.
    for name in ["alpha", "alpha-clone"] {
        let out = Command::new(bin)
            .args(["--data-dir", data_dir, "cell", "rm", name])
            .output()
            .expect("run cell rm");
        assert!(out.status.success(), "rm {name} failed");
    }
}
