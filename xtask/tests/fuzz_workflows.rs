use std::path::Path;

use serde_json::Value;

fn validate(workflow: &Value, job_name: &str, pinned: &str) -> Result<(), String> {
    let job = &workflow["jobs"][job_name];
    let toolchain = job["env"]["FUZZ_TOOLCHAIN"]
        .as_str()
        .ok_or_else(|| format!("{job_name}: missing FUZZ_TOOLCHAIN"))?;
    if toolchain != pinned || !toolchain.starts_with("nightly-") {
        return Err(format!(
            "{job_name}: toolchain {toolchain} does not match pinned builder toolchain {pinned}"
        ));
    }
    let steps = job["steps"]
        .as_array()
        .ok_or_else(|| format!("{job_name}: missing steps"))?;
    let installed = steps.iter().any(|step| {
        step["uses"]
            .as_str()
            .is_some_and(|u| u.starts_with("dtolnay/rust-toolchain@"))
            && step["with"]["toolchain"].as_str() == Some("${{ env.FUZZ_TOOLCHAIN }}")
    });
    if !installed {
        return Err(format!("{job_name}: pinned toolchain is not installed"));
    }

    let mut builds = 0;
    let mut runs = 0;
    for step in steps {
        let Some(command) = step["run"].as_str() else {
            continue;
        };
        if !command.contains("cargo ") {
            continue;
        }
        if step["env"]["RUSTUP_TOOLCHAIN"].as_str() != Some("${{ env.FUZZ_TOOLCHAIN }}") {
            return Err(format!(
                "{job_name}: step {} does not explicitly select the pinned nightly",
                step["name"].as_str().unwrap_or("unnamed")
            ));
        }
        if command.contains("cargo fuzz build") {
            builds += 1;
        }
        if command.contains("cargo fuzz run") {
            runs += 1;
        }
    }
    if builds != 1 || runs != 1 {
        return Err(format!(
            "{job_name}: expected one fuzz build step and one fuzz run step"
        ));
    }
    Ok(())
}

#[test]
fn fuzz_workflows_select_pinned_nightly_for_every_cargo_step() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let dockerfile =
        std::fs::read_to_string(root.join(".clusterfuzzlite/Dockerfile")).expect("read Dockerfile");
    let pinned = dockerfile
        .lines()
        .find_map(|line| line.strip_prefix("ARG FUZZ_TOOLCHAIN="))
        .expect("pinned fuzz toolchain in Dockerfile");

    for (file, job) in [
        ("cflite.yml", "fuzz"),
        ("defensive-security.yml", "fuzz-smoke"),
    ] {
        let text = std::fs::read_to_string(root.join(".github/workflows").join(file))
            .expect("read fuzz workflow");
        let workflow: Value = serde_saphyr::from_str(&text).expect("parse fuzz workflow");
        validate(&workflow, job, pinned).unwrap_or_else(|e| panic!("{file}: {e}"));

        let count = workflow["jobs"][job]["steps"]
            .as_array()
            .expect("steps")
            .len();
        for index in 0..count {
            let step = &workflow["jobs"][job]["steps"][index];
            if step["run"]
                .as_str()
                .is_some_and(|run| run.contains("cargo "))
            {
                let mut changed = workflow.clone();
                changed["jobs"][job]["steps"][index]["env"]
                    .as_object_mut()
                    .expect("step environment")
                    .remove("RUSTUP_TOOLCHAIN");
                assert!(
                    validate(&changed, job, pinned).is_err(),
                    "{file}: removing the toolchain override from step {index} must fail"
                );
            }
        }
    }
}
