//! `tachyk verify` — pure-Rust supply-chain verification for tachyk release artifacts.

use clap::{Args, ValueEnum};
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use tachyk_security::{
    DEFAULT_OIDC_ISSUER, DEFAULT_RELEASE_IDENTITY_REGEXP, SupplyChainVerificationReport,
    VerifyPolicy, VerifyRequest, verify_artifact_supply_chain,
};

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyOutputFormat {
    Text,
    Json,
}

#[derive(Args, Debug)]
pub struct VerifyArgs {
    /// Path to the binary, tarball, script, or package artifact to verify.
    pub artifact: PathBuf,
    /// Path to the Cosign/Sigstore bundle (.sigstore.json). Auto-detected as <artifact>.sigstore.json if present.
    #[arg(long)]
    pub bundle: Option<PathBuf>,
    /// Path to a SHA256SUMS (or SHA256SUMS-darwin) checksum manifest.
    #[arg(long)]
    pub checksums: Option<PathBuf>,
    /// Path to the Sigstore bundle for --checksums. Auto-detected as <checksums>.sigstore.json if present.
    #[arg(long)]
    pub checksums_bundle: Option<PathBuf>,
    /// Expected lowercase SHA-256 hex digest of the artifact.
    #[arg(long)]
    pub sha256: Option<String>,
    /// Path to an in-toto v1 SLSA v1 provenance file (.intoto.jsonl).
    #[arg(long)]
    pub provenance: Option<PathBuf>,
    /// Path to the Sigstore bundle for --provenance. Auto-detected as <provenance>.sigstore.json if present.
    #[arg(long)]
    pub provenance_bundle: Option<PathBuf>,
    /// Pinned Fulcio certificate SAN URI regular expression.
    #[arg(long, default_value = DEFAULT_RELEASE_IDENTITY_REGEXP)]
    pub certificate_identity_regexp: String,
    /// Pinned Fulcio OIDC issuer URL.
    #[arg(long, default_value = DEFAULT_OIDC_ISSUER)]
    pub certificate_oidc_issuer: String,
    /// Path to a custom Sigstore trusted_root.json (defaults to the embedded Sigstore Public Good root).
    #[arg(long)]
    pub trust_root: Option<PathBuf>,
    /// Output format (text or json).
    #[arg(long, value_enum, default_value_t = VerifyOutputFormat::Text)]
    pub output: VerifyOutputFormat,
}

pub fn run_verify_cmd(args: VerifyArgs) -> Result<(), Box<dyn Error>> {
    let trust_root_json = match args.trust_root {
        Some(path) => Some(
            fs::read_to_string(&path)
                .map_err(|e| format!("cannot read trust root {}: {e}", path.display()))?,
        ),
        None => None,
    };

    let req = VerifyRequest {
        artifact: args.artifact,
        expected_sha256: args.sha256,
        checksums_path: args.checksums,
        checksums_bundle_path: args.checksums_bundle,
        bundle_path: args.bundle,
        provenance_path: args.provenance,
        provenance_bundle_path: args.provenance_bundle,
        policy: VerifyPolicy {
            identity_regexp: args.certificate_identity_regexp,
            oidc_issuer: args.certificate_oidc_issuer,
            trust_root_json,
        },
    };

    let report = verify_artifact_supply_chain(&req)?;
    match args.output {
        VerifyOutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        VerifyOutputFormat::Text => print_report_text(&report),
    }
    Ok(())
}

fn print_report_text(report: &SupplyChainVerificationReport) {
    println!("Artifact: {}", report.artifact);
    println!("Size:     {} bytes", report.size_bytes);
    println!("SHA-256:  {}", report.sha256);
    if report.checksum_verified {
        println!("Checksum: verified");
    }
    if let Some(b) = &report.bundle {
        println!("Sigstore bundle: verified ({})", b.bundle_path);
        println!("  Identity:  {}", b.identity);
        println!("  Issuer:    {}", b.issuer);
        println!(
            "  Rekor log: index {} (integratedTime {}, inclusion proof: {})",
            b.log_index,
            b.integrated_time,
            if b.inclusion_proof_verified {
                "verified"
            } else {
                "not present"
            }
        );
    }
    if let Some(cb) = &report.checksums_bundle {
        println!("Checksums bundle: verified ({})", cb.bundle_path);
        println!("  Identity:  {}", cb.identity);
        println!("  Issuer:    {}", cb.issuer);
        println!("  Rekor log: index {}", cb.log_index);
    }
    if let Some(p) = &report.provenance {
        println!("SLSA provenance: verified ({})", p.provenance_path);
        println!("  Builder:   {}", p.builder_id);
        println!("  Subject:   {} ({})", p.subject_name, p.subject_sha256);
        println!(
            "  Bundle:    {}",
            if p.bundle_verified {
                "verified"
            } else {
                "not present"
            }
        );
    }
}
