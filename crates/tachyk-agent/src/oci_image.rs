use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tar::{Archive, EntryType};
use thiserror::Error;

static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

const IMAGE_CONFIG_FILE: &str = ".tachyk_image_config.json";
const UNPACKED_MARKER_FILE: &str = ".tachyk_unpacked";

#[derive(Debug, Error)]
pub enum ImageError {
    #[error("invalid image reference: {0}")]
    InvalidRef(String),
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("registry returned status {0}: {1}")]
    RegistryStatus(u16, String),
    #[error("no matching platform manifest found for {0}/{1}")]
    NoMatchingPlatform(String, String),
    #[error("unsafe tar entry path rejected: {0}")]
    UnsafePath(String),
    #[error("image signature policy rejected {0}: {1}")]
    SignaturePolicy(String, String),
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OciImageConfig {
    #[serde(default)]
    pub entrypoint: Vec<String>,
    #[serde(default)]
    pub cmd: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub working_dir: String,
}

#[derive(Debug, Deserialize)]
struct RawOciImageConfigDoc {
    config: Option<RawOciConfigSection>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawOciConfigSection {
    entrypoint: Option<Vec<String>>,
    cmd: Option<Vec<String>>,
    env: Option<Vec<String>>,
    working_dir: Option<String>,
}

/// Reads the persisted OCI image config from an unpacked rootfs, if present.
pub fn read_image_config(rootfs: &Path) -> Option<OciImageConfig> {
    let raw = fs::read(rootfs.join(IMAGE_CONFIG_FILE)).ok()?;
    serde_json::from_slice(&raw).ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRef {
    pub registry: String,
    pub repository: String,
    pub reference: String,
}

impl ImageRef {
    /// Parses standard OCI/Docker image references:
    /// - `"alpine"` -> `registry-1.docker.io/library/alpine:latest`
    /// - `"nginx:1.27"` -> `registry-1.docker.io/library/nginx:1.27`
    /// - `"ghcr.io/org/app:v2"` -> `ghcr.io/org/app:v2`
    /// - `"localhost:5000/svc@sha256:abc"` -> `localhost:5000/svc@sha256:abc`
    pub fn parse(input: &str) -> Result<Self, ImageError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(ImageError::InvalidRef(input.to_string()));
        }

        let (name_part, reference) = if let Some((n, digest)) = trimmed.split_once('@') {
            if digest.is_empty() {
                return Err(ImageError::InvalidRef(input.to_string()));
            }
            (n, digest.to_string())
        } else {
            let last_slash = trimmed.rfind('/');
            let last_colon = trimmed.rfind(':');
            if let Some(c) = last_colon
                && last_slash.is_none_or(|s| c > s)
            {
                let tag = &trimmed[c + 1..];
                if tag.is_empty() {
                    return Err(ImageError::InvalidRef(input.to_string()));
                }
                (&trimmed[..c], tag.to_string())
            } else {
                (trimmed, "latest".to_string())
            }
        };

        let (registry, repository) = if let Some((first, rest)) = name_part.split_once('/') {
            if first.contains('.') || first.contains(':') || first == "localhost" {
                let reg = if first == "docker.io" {
                    "registry-1.docker.io"
                } else {
                    first
                };
                (reg.to_string(), rest.to_string())
            } else {
                ("registry-1.docker.io".to_string(), name_part.to_string())
            }
        } else {
            (
                "registry-1.docker.io".to_string(),
                format!("library/{name_part}"),
            )
        };

        if repository.is_empty() {
            return Err(ImageError::InvalidRef(input.to_string()));
        }

        Ok(Self {
            registry,
            repository,
            reference,
        })
    }

    pub fn cache_key(&self) -> String {
        format!("{}_{}_{}", self.registry, self.repository, self.reference)
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    token: Option<String>,
    access_token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManifestOrIndex {
    manifests: Option<Vec<PlatformDescriptor>>,
    config: Option<ConfigDescriptor>,
    layers: Option<Vec<LayerDescriptor>>,
}

#[derive(Debug, Deserialize)]
struct ConfigDescriptor {
    digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlatformDescriptor {
    digest: String,
    platform: Option<PlatformInfo>,
}

#[derive(Debug, Deserialize)]
struct PlatformInfo {
    os: Option<String>,
    architecture: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LayerDescriptor {
    digest: String,
    media_type: Option<String>,
}

fn host_oci_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn parse_bearer_challenge(header: &str) -> Option<(String, Option<String>, Option<String>)> {
    let rest = header.strip_prefix("Bearer ")?.trim();
    let mut realm = None;
    let mut service = None;
    let mut scope = None;
    for part in rest.split(',') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let val = v.trim().trim_matches('"').to_string();
        match k.trim() {
            "realm" => realm = Some(val),
            "service" => service = Some(val),
            "scope" => scope = Some(val),
            _ => {}
        }
    }
    Some((realm?, service, scope))
}

async fn fetch_bearer_token(
    client: &reqwest::Client,
    www_auth: &str,
) -> Result<Option<String>, ImageError> {
    let Some((realm, service, scope)) = parse_bearer_challenge(www_auth) else {
        return Ok(None);
    };
    let mut params = Vec::new();
    if let Some(s) = service {
        params.push(("service", s));
    }
    if let Some(sc) = scope {
        params.push(("scope", sc));
    }
    let resp = client.get(&realm).query(&params).send().await?;
    if !resp.status().is_success() {
        return Err(ImageError::RegistryStatus(
            resp.status().as_u16(),
            resp.text().await.unwrap_or_default(),
        ));
    }
    let tr: TokenResponse = resp.json().await?;
    Ok(tr.token.or(tr.access_token))
}

async fn get_with_auth(
    client: &reqwest::Client,
    url: &str,
    accept: Option<&str>,
    token: &mut Option<String>,
) -> Result<reqwest::Response, ImageError> {
    let build = |tok: &Option<String>| {
        let mut req = client.get(url);
        if let Some(a) = accept {
            req = req.header("Accept", a);
        }
        if let Some(t) = tok {
            req = req.bearer_auth(t);
        }
        req
    };

    let resp = build(token).send().await?;
    if resp.status() == reqwest::StatusCode::UNAUTHORIZED
        && let Some(www) = resp
            .headers()
            .get("www-authenticate")
            .and_then(|h| h.to_str().ok())
        && let Some(new_tok) = fetch_bearer_token(client, www).await?
    {
        *token = Some(new_tok);
        let retry = build(token).send().await?;
        if !retry.status().is_success() {
            return Err(ImageError::RegistryStatus(
                retry.status().as_u16(),
                retry.text().await.unwrap_or_default(),
            ));
        }
        return Ok(retry);
    }
    if !resp.status().is_success() {
        return Err(ImageError::RegistryStatus(
            resp.status().as_u16(),
            resp.text().await.unwrap_or_default(),
        ));
    }
    Ok(resp)
}

struct StagingGuard {
    path: PathBuf,
    committed: bool,
}

impl StagingGuard {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            committed: false,
        }
    }

    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if !self.committed && self.path.exists() {
            make_tree_writable(&self.path);
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Pulls an OCI/Docker v2 image into `cache_dir` and unpacks its layers into
/// `<cache_dir>/rootfs/<digest_or_key>`, returning the unpacked rootfs path.
pub async fn pull_image(image_ref: &str, cache_dir: &Path) -> Result<PathBuf, ImageError> {
    pull_image_with_mirror(image_ref, cache_dir, None).await
}

/// Pulls an OCI/Docker v2 image into `cache_dir`, trying `registry_mirror` first when
/// configured and falling back to the upstream registry if the mirror fails.
pub async fn pull_image_with_mirror(
    image_ref: &str,
    cache_dir: &Path,
    registry_mirror: Option<&str>,
) -> Result<PathBuf, ImageError> {
    if let Some(mirror_url) = registry_mirror.map(str::trim).filter(|s| !s.is_empty()) {
        match pull_image_from_endpoint(image_ref, cache_dir, Some(mirror_url)).await {
            Ok(rootfs) => return Ok(rootfs),
            Err(_) => {
                // Fall back to direct upstream registry pull if mirror is unreachable or misses.
            }
        }
    }
    pull_image_from_endpoint(image_ref, cache_dir, None).await
}

async fn pull_image_from_endpoint(
    image_ref: &str,
    cache_dir: &Path,
    mirror_url: Option<&str>,
) -> Result<PathBuf, ImageError> {
    let parsed = ImageRef::parse(image_ref)?;
    let blobs_dir = cache_dir.join("blobs").join("sha256");
    let rootfs_base = cache_dir.join("rootfs");
    fs::create_dir_all(&blobs_dir)?;
    fs::create_dir_all(&rootfs_base)?;
    // Image layers keep their archive modes; the cache directories must stay
    // traversable for non-root containers regardless of the agent umask.
    crate::runtime::ensure_container_traversable_dir(cache_dir);
    crate::runtime::ensure_container_traversable_dir(&rootfs_base);

    let scheme =
        if parsed.registry.starts_with("localhost") || parsed.registry.starts_with("127.0.0.1") {
            "http"
        } else {
            "https"
        };
    let accept_manifest = concat!(
        "application/vnd.oci.image.index.v1+json, ",
        "application/vnd.docker.distribution.manifest.list.v2+json, ",
        "application/vnd.oci.image.manifest.v1+json, ",
        "application/vnd.docker.distribution.manifest.v2+json"
    );

    let client = reqwest::Client::builder().build()?;
    let mut token = None;
    let build_manifest_url = |reference: &str| -> String {
        if let Some(mirror) = mirror_url {
            let base = mirror.trim_end_matches('/');
            format!(
                "{base}/v2/{}/manifests/{reference}?ns={}",
                parsed.repository, parsed.registry
            )
        } else {
            format!(
                "{scheme}://{}/v2/{}/manifests/{reference}",
                parsed.registry, parsed.repository
            )
        }
    };
    let build_blob_url = |digest: &str| -> String {
        if let Some(mirror) = mirror_url {
            let base = mirror.trim_end_matches('/');
            format!(
                "{base}/v2/{}/blobs/{digest}?ns={}",
                parsed.repository, parsed.registry
            )
        } else {
            format!(
                "{scheme}://{}/v2/{}/blobs/{digest}",
                parsed.registry, parsed.repository
            )
        }
    };
    let manifest_url = build_manifest_url(&parsed.reference);
    let resp = get_with_auth(&client, &manifest_url, Some(accept_manifest), &mut token).await?;
    let manifest_bytes = resp.bytes().await?;
    let signed_digest = crate::image_signature::manifest_digest(&manifest_bytes);
    let mut manifest_digest = Some(signed_digest.clone());
    let mut doc: ManifestOrIndex = serde_json::from_slice(&manifest_bytes)?;

    // Resolve multi-arch index to linux/<host_arch>
    if let Some(list) = doc.manifests {
        let target_arch = host_oci_arch();
        let chosen = list
            .into_iter()
            .find(|d| {
                d.platform.as_ref().is_some_and(|p| {
                    p.os.as_deref() == Some("linux")
                        && p.architecture.as_deref() == Some(target_arch)
                })
            })
            .ok_or_else(|| {
                ImageError::NoMatchingPlatform("linux".to_string(), target_arch.to_string())
            })?;
        let sub_url = build_manifest_url(&chosen.digest);
        let sub_resp = get_with_auth(&client, &sub_url, Some(accept_manifest), &mut token).await?;
        let sub_bytes = sub_resp.bytes().await?;
        if signature_required(&parsed)? {
            verify_image_content(&parsed, "platform manifest", &sub_bytes, &chosen.digest)?;
        }
        manifest_digest = Some(chosen.digest);
        doc = serde_json::from_slice(&sub_bytes)?;
    }
    let verified_image = signature_required(&parsed)?;
    if verified_image && parsed.reference.contains(':') && parsed.reference != signed_digest {
        return Err(ImageError::SignaturePolicy(
            image_name(&parsed),
            "image manifest does not match the requested digest".to_string(),
        ));
    }

    let rootfs_key = manifest_digest
        .as_deref()
        .and_then(|d| d.strip_prefix("sha256:"))
        .map(ToString::to_string)
        .unwrap_or_else(|| parsed.cache_key());
    enforce_image_signature(
        &client,
        &parsed,
        mirror_url,
        Some(signed_digest.as_str()),
        &mut token,
    )
    .await?;
    let rootfs_dir = rootfs_base.join(&rootfs_key);
    let marker = rootfs_dir.join(UNPACKED_MARKER_FILE);
    if marker.exists() {
        return Ok(rootfs_dir);
    }

    // Fetch optional OCI image config (Entrypoint/Cmd/Env/WorkingDir).
    let mut image_cfg = None;
    if let Some(cfg_desc) = doc.config {
        let cfg_url = build_blob_url(&cfg_desc.digest);
        let cfg_doc = if verified_image {
            let cfg_resp = get_with_auth(&client, &cfg_url, None, &mut token).await?;
            let cfg_bytes = cfg_resp.bytes().await?;
            verify_image_content(&parsed, "image config", &cfg_bytes, &cfg_desc.digest)?;
            Some(serde_json::from_slice::<RawOciImageConfigDoc>(&cfg_bytes)?)
        } else if let Ok(cfg_resp) = get_with_auth(&client, &cfg_url, None, &mut token).await {
            cfg_resp.json::<RawOciImageConfigDoc>().await.ok()
        } else {
            None
        };
        if let Some(raw_doc) = cfg_doc
            && let Some(sec) = raw_doc.config
        {
            image_cfg = Some(OciImageConfig {
                entrypoint: sec.entrypoint.unwrap_or_default(),
                cmd: sec.cmd.unwrap_or_default(),
                env: sec.env.unwrap_or_default(),
                working_dir: sec.working_dir.unwrap_or_default(),
            });
        }
    }

    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging = rootfs_base.join(format!("{rootfs_key}.tmp-{}-{seq}", std::process::id()));
    let mut staging_guard = StagingGuard::new(staging.clone());
    fs::create_dir_all(&staging)?;
    // The staging directory becomes the image rootfs; its own mode must not
    // depend on the agent umask, or non-root containers cannot load libraries.
    crate::runtime::ensure_container_traversable_dir(&staging);

    let layers = doc.layers.unwrap_or_default();
    for layer in &layers {
        let hex = layer
            .digest
            .strip_prefix("sha256:")
            .unwrap_or(&layer.digest);
        if verified_image {
            crate::image_signature::validate_sha256_digest(&layer.digest)
                .map_err(|e| ImageError::SignaturePolicy(image_name(&parsed), e))?;
        }
        let blob_path = blobs_dir.join(hex);
        if !blob_path.exists() {
            let blob_url = build_blob_url(&layer.digest);
            let blob_resp = get_with_auth(&client, &blob_url, None, &mut token).await?;
            let bytes = blob_resp.bytes().await?;
            if verified_image {
                verify_image_content(&parsed, "image layer", &bytes, &layer.digest)?;
            }
            let blob_seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_blob = blobs_dir.join(format!("{hex}.part-{}-{blob_seq}", std::process::id()));
            let mut f = File::create(&tmp_blob)?;
            f.write_all(&bytes)?;
            drop(f);
            if !blob_path.exists() {
                if fs::rename(&tmp_blob, &blob_path).is_err() && !blob_path.exists() {
                    let _ = fs::remove_file(&tmp_blob);
                    return Err(ImageError::Io(io::Error::other(format!(
                        "failed to finalize blob {hex}"
                    ))));
                }
            } else {
                let _ = fs::remove_file(&tmp_blob);
            }
        }

        if verified_image {
            let meta = fs::symlink_metadata(&blob_path)?;
            if !meta.file_type().is_file() {
                return Err(ImageError::SignaturePolicy(
                    image_name(&parsed),
                    "cached image layer is not a regular file".to_string(),
                ));
            }
            let actual = file_manifest_digest(&blob_path)?;
            if actual != layer.digest {
                return Err(ImageError::SignaturePolicy(
                    image_name(&parsed),
                    "cached image layer digest mismatch".to_string(),
                ));
            }
        }

        let is_gzip = layer
            .media_type
            .as_deref()
            .is_some_and(|m| m.contains("gzip") || m.ends_with("+gzip"));
        unpack_layer_tar(&blob_path, &staging, is_gzip)?;
    }

    // Ensure standard OCI container mountpoints exist inside the unpacked rootfs.
    for sub in ["proc", "dev", "tmp", "work"] {
        let p = staging.join(sub);
        if fs::symlink_metadata(&p).is_err() {
            let _ = fs::create_dir_all(&p);
        }
    }

    if let Some(cfg) = image_cfg
        && let Ok(encoded) = serde_json::to_vec(&cfg)
    {
        let _ = fs::write(staging.join(IMAGE_CONFIG_FILE), encoded);
    }

    finalize_staged_rootfs(&mut staging_guard, &rootfs_dir)?;
    Ok(rootfs_dir)
}

fn image_name(parsed: &ImageRef) -> String {
    format!("{}/{}", parsed.registry, parsed.repository)
}

fn signature_required(parsed: &ImageRef) -> Result<bool, ImageError> {
    let policy = crate::image_signature::ImageSignaturePolicy::load()
        .map_err(|e| ImageError::SignaturePolicy(image_name(parsed), e))?;
    Ok(policy
        .requirement(&parsed.registry, &parsed.repository)
        .is_some_and(|rule| rule.require_signature))
}

fn verify_image_content(
    parsed: &ImageRef,
    kind: &str,
    content: &[u8],
    expected: &str,
) -> Result<(), ImageError> {
    if crate::image_signature::manifest_digest(content) != expected {
        return Err(ImageError::SignaturePolicy(
            image_name(parsed),
            format!("{kind} digest mismatch"),
        ));
    }
    Ok(())
}

fn file_manifest_digest(path: &Path) -> Result<String, ImageError> {
    use sha2::{Digest, Sha256};
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let mut out = String::from("sha256:");
    for b in hasher.finalize() {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

async fn enforce_image_signature(
    client: &reqwest::Client,
    parsed: &ImageRef,
    mirror_url: Option<&str>,
    manifest_digest: Option<&str>,
    token: &mut Option<String>,
) -> Result<(), ImageError> {
    let policy = crate::image_signature::ImageSignaturePolicy::load()
        .map_err(|e| ImageError::SignaturePolicy(image_name(parsed), e))?;
    let Some(rule) = policy.requirement(&parsed.registry, &parsed.repository) else {
        return Ok(());
    };
    if !rule.require_signature {
        return Ok(());
    }
    let Some(digest) = manifest_digest else {
        return Err(ImageError::SignaturePolicy(
            image_name(parsed),
            "image manifest digest is missing".to_string(),
        ));
    };
    let ref_tag = crate::image_signature::referrers_tag(digest)
        .map_err(|e| ImageError::SignaturePolicy(image_name(parsed), e))?;
    let scheme =
        if parsed.registry.starts_with("localhost") || parsed.registry.starts_with("127.0.0.1") {
            "http"
        } else {
            "https"
        };
    let build_manifest_url = |reference: &str| -> String {
        if let Some(mirror) = mirror_url {
            format!(
                "{}/v2/{}/manifests/{}?ns={}",
                mirror.trim_end_matches('/'),
                parsed.repository,
                reference,
                parsed.registry
            )
        } else {
            format!(
                "{scheme}://{}/v2/{}/manifests/{reference}",
                parsed.registry, parsed.repository
            )
        }
    };
    let build_blob_url = |blob_digest: &str| -> String {
        if let Some(mirror) = mirror_url {
            format!(
                "{}/v2/{}/blobs/{}?ns={}",
                mirror.trim_end_matches('/'),
                parsed.repository,
                blob_digest,
                parsed.registry
            )
        } else {
            format!(
                "{scheme}://{}/v2/{}/blobs/{blob_digest}",
                parsed.registry, parsed.repository
            )
        }
    };
    let referrers_api_url = if let Some(mirror) = mirror_url {
        format!(
            "{}/v2/{}/referrers/{}?ns={}",
            mirror.trim_end_matches('/'),
            parsed.repository,
            digest,
            parsed.registry
        )
    } else {
        format!(
            "{scheme}://{}/v2/{}/referrers/{digest}",
            parsed.registry, parsed.repository
        )
    };
    let accept_index = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json";
    let accept_manifest = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";

    // Try OCI 1.1 Referrers API first; fall back to the OCI 1.1 Referrers tag schema (sha256-<hex>),
    // which GHCR uses for Cosign v3 Sigstore v0.3 bundles.
    let index_resp =
        match get_with_auth(client, &referrers_api_url, Some(accept_index), token).await {
            Ok(resp) => resp,
            Err(_) => {
                let ref_tag_url = build_manifest_url(&ref_tag);
                get_with_auth(client, &ref_tag_url, Some(accept_index), token)
                .await
                .map_err(|e| {
                    ImageError::SignaturePolicy(
                        image_name(parsed),
                        format!(
                            "required Cosign OCI referrer signature is missing or unavailable: {e}"
                        ),
                    )
                })?
            }
        };
    let index_bytes = index_resp.bytes().await?;
    let referrers = crate::image_signature::select_signature_referrers(&index_bytes)
        .map_err(|e| ImageError::SignaturePolicy(image_name(parsed), e))?;

    let mut last_error = "no valid Cosign Sigstore bundle signature found".to_string();
    for referrer in referrers {
        let ref_url = build_manifest_url(&referrer.digest);
        let ref_resp = match get_with_auth(client, &ref_url, Some(accept_manifest), token).await {
            Ok(resp) => resp,
            Err(e) => {
                last_error = format!("referrer manifest download failed: {e}");
                continue;
            }
        };
        let ref_bytes = ref_resp.bytes().await?;
        if crate::image_signature::manifest_digest(&ref_bytes) != referrer.digest {
            last_error = "OCI referrer manifest digest mismatch".to_string();
            continue;
        }
        let layer_digests =
            match crate::image_signature::extract_bundle_layer_digests(&ref_bytes, digest) {
                Ok(d) => d,
                Err(e) => {
                    last_error = e;
                    continue;
                }
            };
        for layer_digest in layer_digests {
            let blob_url = build_blob_url(&layer_digest);
            let blob_resp = match get_with_auth(client, &blob_url, None, token).await {
                Ok(resp) => resp,
                Err(e) => {
                    last_error = format!("Sigstore bundle blob download failed: {e}");
                    continue;
                }
            };
            let blob_bytes = blob_resp.bytes().await?;
            if crate::image_signature::manifest_digest(&blob_bytes) != layer_digest {
                last_error = "Sigstore bundle blob digest mismatch".to_string();
                continue;
            }
            let bundle_json = match std::str::from_utf8(&blob_bytes) {
                Ok(s) => s,
                Err(e) => {
                    last_error = format!("Sigstore bundle blob is not UTF-8: {e}");
                    continue;
                }
            };
            match crate::image_signature::verify_cosign_dsse_bundle(
                bundle_json,
                digest,
                &rule.identity_regexp,
            ) {
                Ok(()) => return Ok(()),
                Err(e) => last_error = e,
            }
        }
    }
    Err(ImageError::SignaturePolicy(image_name(parsed), last_error))
}

/// Atomically finalizes a staged rootfs directory into `rootfs_dir`, tolerating
/// concurrent pulls of the same image by discarding the duplicate staging directory.
fn finalize_staged_rootfs(
    staging_guard: &mut StagingGuard,
    rootfs_dir: &Path,
) -> Result<(), ImageError> {
    let marker = rootfs_dir.join(UNPACKED_MARKER_FILE);
    if marker.exists() {
        return Ok(());
    }
    File::create(staging_guard.path.join(UNPACKED_MARKER_FILE))?;
    match fs::rename(&staging_guard.path, rootfs_dir) {
        Ok(()) => {
            staging_guard.commit();
            Ok(())
        }
        Err(e) => {
            if marker.exists() {
                // Another concurrent task finalized the same rootfs first.
                return Ok(());
            }
            // Stale incomplete target directory from an earlier crashed process.
            if rootfs_dir.exists() {
                make_tree_writable(rootfs_dir);
                let _ = fs::remove_dir_all(rootfs_dir);
                fs::rename(&staging_guard.path, rootfs_dir)?;
                staging_guard.commit();
                return Ok(());
            }
            Err(ImageError::Io(e))
        }
    }
}

fn is_gzip_magic(path: &Path) -> io::Result<bool> {
    let mut f = File::open(path)?;
    let mut magic = [0u8; 2];
    let n = f.read(&mut magic)?;
    Ok(n == 2 && magic == [0x1f, 0x8b])
}

/// Safely unpacks a single OCI tar (or tar.gz) layer into `dest`, rejecting path traversal
/// (`..`, absolute escape), resolving symlinks strictly within `dest`, handling hardlinks
/// and read-only overwrites, and applying OCI whiteout files (`.wh.<name>` and `.wh..wh..opq`).
pub fn unpack_layer_tar(tar_path: &Path, dest: &Path, gzip: bool) -> Result<(), ImageError> {
    let use_gzip = gzip || is_gzip_magic(tar_path)?;
    let file = File::open(tar_path)?;
    if use_gzip {
        let dec = GzDecoder::new(file);
        unpack_archive(Archive::new(dec), dest)
    } else {
        unpack_archive(Archive::new(file), dest)
    }
}

fn sanitize_rel_path(path: &Path) -> Result<PathBuf, ImageError> {
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            Component::Normal(p) => clean.push(p),
            Component::ParentDir => {
                return Err(ImageError::UnsafePath(path.to_string_lossy().into_owned()));
            }
        }
    }
    Ok(clean)
}

/// Resolves `rel` strictly inside `dest`, following any intermediate symlinks within `dest`
/// (chroot-confined: an absolute symlink target like `/usr/lib` resolves to `dest/usr/lib`).
/// The final component is NOT followed so callers can replace symlinks or create new entries.
fn resolve_parent_in_rootfs(dest: &Path, rel: &Path) -> Result<(PathBuf, PathBuf), ImageError> {
    let mut comps: Vec<std::ffi::OsString> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            _ => None,
        })
        .collect();
    let Some(file_name) = comps.pop() else {
        return Ok((dest.to_path_buf(), PathBuf::new()));
    };

    let mut cur_rel = PathBuf::new();
    let mut idx = 0usize;
    let mut depth = 0usize;
    while idx < comps.len() {
        let seg = &comps[idx];
        let next_rel = cur_rel.join(seg);
        let next_abs = dest.join(&next_rel);
        match fs::symlink_metadata(&next_abs) {
            Ok(meta) if meta.file_type().is_symlink() => {
                depth += 1;
                if depth > 40 {
                    return Err(ImageError::UnsafePath(format!(
                        "symlink loop resolving {}",
                        rel.display()
                    )));
                }
                let link_target = fs::read_link(&next_abs)?;
                let mut resolved_base = if link_target.is_absolute() {
                    PathBuf::new()
                } else {
                    cur_rel.clone()
                };
                for lc in link_target.components() {
                    match lc {
                        Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
                        Component::ParentDir => {
                            resolved_base.pop();
                        }
                        Component::Normal(s) => resolved_base.push(s),
                    }
                }
                let mut new_comps: Vec<std::ffi::OsString> = resolved_base
                    .components()
                    .filter_map(|c| match c {
                        Component::Normal(s) => Some(s.to_os_string()),
                        _ => None,
                    })
                    .collect();
                new_comps.extend(comps[idx + 1..].iter().cloned());
                comps = new_comps;
                cur_rel.clear();
                idx = 0;
            }
            _ => {
                cur_rel = next_rel;
                idx += 1;
            }
        }
    }

    let parent_abs = dest.join(&cur_rel);
    Ok((parent_abs, PathBuf::from(file_name)))
}

/// Resolves a full path (including final component if it is a symlink) strictly within `dest`.
fn resolve_target_in_rootfs(dest: &Path, rel: &Path) -> Result<PathBuf, ImageError> {
    let (parent_abs, fname) = resolve_parent_in_rootfs(dest, rel)?;
    if fname.as_os_str().is_empty() {
        return Ok(parent_abs);
    }
    Ok(parent_abs.join(fname))
}

#[cfg(unix)]
fn ensure_writable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_symlink()
    {
        let mode = meta.permissions().mode();
        let needed = if meta.is_dir() { 0o700 } else { 0o200 };
        if mode & needed != needed {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode | needed));
        }
    }
}

#[cfg(not(unix))]
fn ensure_writable(_path: &Path) {}

fn make_tree_writable(root: &Path) {
    ensure_writable(root);
    if let Ok(rd) = fs::read_dir(root) {
        for entry in rd.flatten() {
            let p = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.is_dir() {
                    make_tree_writable(&p);
                } else if !meta.file_type().is_symlink() {
                    ensure_writable(&p);
                }
            }
        }
    }
}

fn remove_existing_path(path: &Path) -> io::Result<()> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if let Some(parent) = path.parent() {
        ensure_writable(parent);
    }
    if meta.is_dir() {
        make_tree_writable(path);
        fs::remove_dir_all(path)
    } else {
        ensure_writable(path);
        fs::remove_file(path)
    }
}

#[cfg(unix)]
fn apply_mode_best_effort(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        // chmod follows symlinks; never change the mode of a target outside the unpack root.
        return;
    }
    let perm = fs::Permissions::from_mode(mode & 0o7777);
    if fs::set_permissions(path, perm).is_err() {
        // Unprivileged extraction may reject setuid/setgid/sticky bits; retry with basic 0o777.
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o0777));
    }
}

#[cfg(not(unix))]
fn apply_mode_best_effort(_path: &Path, _mode: u32) {}

fn unpack_archive<R: io::Read>(mut archive: Archive<R>, dest: &Path) -> Result<(), ImageError> {
    let mut deferred_hardlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut deferred_dir_modes: Vec<(PathBuf, u32)> = Vec::new();

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let entry_type = entry.header().entry_type();
        let raw_path = entry.path()?.into_owned();
        let rel = sanitize_rel_path(&raw_path)?;
        if rel.as_os_str().is_empty() {
            continue;
        }

        let (parent_dir, fname_buf) = resolve_parent_in_rootfs(dest, &rel)?;
        if let Some(fname) = fname_buf.to_str() {
            if fname == ".wh..wh..opq" {
                if let Ok(meta) = fs::symlink_metadata(&parent_dir)
                    && meta.is_dir()
                {
                    ensure_writable(&parent_dir);
                    for child in fs::read_dir(&parent_dir)? {
                        let c = child?;
                        let _ = remove_existing_path(&c.path());
                    }
                }
                continue;
            }
            if let Some(deleted) = fname.strip_prefix(".wh.") {
                let target = parent_dir.join(deleted);
                let _ = remove_existing_path(&target);
                continue;
            }
        }

        let out_path = parent_dir.join(&fname_buf);
        let mode = entry.header().mode().ok();

        match entry_type {
            EntryType::Directory => {
                if let Some(parent) = out_path.parent() {
                    ensure_writable(parent);
                    fs::create_dir_all(parent)?;
                }
                match fs::symlink_metadata(&out_path) {
                    Ok(meta) if meta.is_dir() => {
                        ensure_writable(&out_path);
                    }
                    Ok(meta) if meta.file_type().is_symlink() => {
                        // Keep existing directory symlink (e.g. usrmerge bin -> usr/bin)
                        // and ensure its in-rootfs target exists.
                        let target_abs = resolve_target_in_rootfs(dest, &rel)?;
                        if let Ok(link_target) = fs::read_link(&out_path) {
                            let resolved = if link_target.is_absolute() {
                                sanitize_rel_path(&link_target)
                                    .map(|r| dest.join(r))
                                    .unwrap_or(target_abs)
                            } else {
                                parent_dir.join(&link_target)
                            };
                            if fs::symlink_metadata(&resolved).is_err() {
                                let _ = fs::create_dir_all(&resolved);
                            }
                        }
                        continue;
                    }
                    Ok(_) => {
                        remove_existing_path(&out_path)?;
                        fs::create_dir_all(&out_path)?;
                    }
                    Err(_) => {
                        fs::create_dir_all(&out_path)?;
                    }
                }
                if let Some(m) = mode {
                    if m & 0o700 != 0o700 {
                        // Defer restrictive dir permissions until after child entries are written.
                        deferred_dir_modes.push((out_path, m));
                    } else {
                        apply_mode_best_effort(&out_path, m);
                    }
                }
            }
            EntryType::Regular | EntryType::Continuous => {
                fs::create_dir_all(&parent_dir)?;
                ensure_writable(&parent_dir);
                remove_existing_path(&out_path)?;
                let mut out_file = File::create(&out_path)?;
                io::copy(&mut entry, &mut out_file)?;
                drop(out_file);
                if let Some(m) = mode {
                    apply_mode_best_effort(&out_path, m);
                }
            }
            EntryType::Symlink => {
                let Some(link_name) = entry.link_name()? else {
                    continue;
                };
                fs::create_dir_all(&parent_dir)?;
                ensure_writable(&parent_dir);
                remove_existing_path(&out_path)?;
                #[cfg(unix)]
                std::os::unix::fs::symlink(link_name.as_ref(), &out_path)?;
                #[cfg(not(unix))]
                let _ = link_name;
            }
            EntryType::Link => {
                let Some(link_name) = entry.link_name()? else {
                    continue;
                };
                let target_rel = sanitize_rel_path(link_name.as_ref())?;
                deferred_hardlinks.push((target_rel, rel));
            }
            EntryType::Char | EntryType::Block => {
                // Skip device nodes; unprivileged containers get EPERM on mknod and /dev is tmpfs.
                continue;
            }
            EntryType::Fifo => {
                fs::create_dir_all(&parent_dir)?;
                ensure_writable(&parent_dir);
                let _ = remove_existing_path(&out_path);
                #[cfg(unix)]
                if let Ok(c_path) = std::ffi::CString::new(out_path.to_string_lossy().as_bytes()) {
                    let m = mode.unwrap_or(0o644) as libc::mode_t;
                    unsafe {
                        let _ = libc::mkfifo(c_path.as_ptr(), m);
                    }
                }
            }
            _ => {
                // Metadata/extended headers (PAX, GNU long name/link) are handled by the tar crate.
                continue;
            }
        }
    }

    // Second pass: materialize hardlinks strictly within dest.
    for (target_rel, link_rel) in deferred_hardlinks {
        let target_path = resolve_target_in_rootfs(dest, &target_rel)?;
        let (parent_dir, fname_buf) = resolve_parent_in_rootfs(dest, &link_rel)?;
        let out_path = parent_dir.join(&fname_buf);
        fs::create_dir_all(&parent_dir)?;
        ensure_writable(&parent_dir);
        if fs::symlink_metadata(&target_path).is_err() {
            continue;
        }
        remove_existing_path(&out_path)?;
        if fs::hard_link(&target_path, &out_path).is_err() {
            // Fallback to copy if filesystem/permissions disallow hard_link.
            let _ = fs::copy(&target_path, &out_path);
        }
    }

    // Apply deferred restrictive directory modes in reverse depth order (children before parents).
    deferred_dir_modes.sort_by_key(|a| std::cmp::Reverse(a.0.components().count()));
    for (dir_path, m) in deferred_dir_modes {
        if fs::symlink_metadata(&dir_path).is_ok() {
            apply_mode_best_effort(&dir_path, m);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tar::{Builder, Header};
    use tempfile::TempDir;

    #[test]
    fn image_ref_parsing_defaults_and_custom_registries() {
        let r1 = ImageRef::parse("alpine").unwrap();
        assert_eq!(r1.registry, "registry-1.docker.io");
        assert_eq!(r1.repository, "library/alpine");
        assert_eq!(r1.reference, "latest");

        let r2 = ImageRef::parse("nginx:1.27").unwrap();
        assert_eq!(r2.repository, "library/nginx");
        assert_eq!(r2.reference, "1.27");

        let r3 = ImageRef::parse("ghcr.io/acme/worker:v2.1").unwrap();
        assert_eq!(r3.registry, "ghcr.io");
        assert_eq!(r3.repository, "acme/worker");
        assert_eq!(r3.reference, "v2.1");

        let r4 = ImageRef::parse("localhost:5000/api@sha256:deadbeef").unwrap();
        assert_eq!(r4.registry, "localhost:5000");
        assert_eq!(r4.repository, "api");
        assert_eq!(r4.reference, "sha256:deadbeef");

        assert!(ImageRef::parse("").is_err());
    }

    fn append_file<W: Write>(b: &mut Builder<W>, path: &str, data: &[u8], mode: u32) {
        let mut h = Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(mode);
        h.set_cksum();
        b.append_data(&mut h, path, data).unwrap();
    }

    fn append_dir<W: Write>(b: &mut Builder<W>, path: &str, mode: u32) {
        let mut h = Header::new_gnu();
        h.set_entry_type(EntryType::Directory);
        h.set_size(0);
        h.set_mode(mode);
        h.set_cksum();
        b.append_data(&mut h, path, &[][..]).unwrap();
    }

    fn append_symlink<W: Write>(b: &mut Builder<W>, path: &str, target: &str) {
        let mut h = Header::new_gnu();
        h.set_entry_type(EntryType::Symlink);
        h.set_size(0);
        h.set_mode(0o777);
        b.append_link(&mut h, path, target).unwrap();
    }

    fn append_hardlink<W: Write>(b: &mut Builder<W>, path: &str, target: &str) {
        let mut h = Header::new_gnu();
        h.set_entry_type(EntryType::Link);
        h.set_size(0);
        h.set_mode(0o755);
        b.append_link(&mut h, path, target).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn cve_2021_32760_deferred_directory_chmod_does_not_follow_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        let rootfs = tmp.path().join("rootfs");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&rootfs).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();

        let layer = tmp.path().join("chmod.tar");
        {
            let mut b = Builder::new(File::create(&layer).unwrap());
            let mut h = Header::new_gnu();
            h.set_entry_type(EntryType::Directory);
            h.set_size(0);
            h.set_mode(0o500);
            h.set_cksum();
            b.append_data(&mut h, "restricted", std::io::empty())
                .unwrap();

            let mut hs = Header::new_gnu();
            hs.set_entry_type(EntryType::Symlink);
            hs.set_size(0);
            hs.set_mode(0o777);
            hs.set_cksum();
            b.append_link(&mut hs, "restricted", &outside).unwrap();
            b.finish().unwrap();
        }
        unpack_layer_tar(&layer, &rootfs, false).unwrap();
        let mode = fs::metadata(&outside).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o755,
            "deferred directory chmod must not follow a symlink outside the unpack root"
        );
    }

    #[test]
    fn layer_unpack_applies_whiteouts_and_rejects_traversal() {
        let tmp = TempDir::new().unwrap();
        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();

        // Layer 1: create etc/keep.txt and etc/old.txt
        let l1 = tmp.path().join("l1.tar.gz");
        {
            let enc = GzEncoder::new(File::create(&l1).unwrap(), Compression::fast());
            let mut b = Builder::new(enc);
            append_file(&mut b, "etc/keep.txt", b"hello", 0o644);
            append_file(&mut b, "etc/old.txt", b"obsolete", 0o644);
            b.into_inner().unwrap().finish().unwrap();
        }
        unpack_layer_tar(&l1, &rootfs, true).unwrap();
        assert_eq!(
            fs::read_to_string(rootfs.join("etc/keep.txt")).unwrap(),
            "hello"
        );
        assert!(rootfs.join("etc/old.txt").exists());

        // Layer 2: whiteout etc/old.txt
        let l2 = tmp.path().join("l2.tar.gz");
        {
            let enc = GzEncoder::new(File::create(&l2).unwrap(), Compression::fast());
            let mut b = Builder::new(enc);
            append_file(&mut b, "etc/.wh.old.txt", b"", 0o644);
            b.into_inner().unwrap().finish().unwrap();
        }
        unpack_layer_tar(&l2, &rootfs, true).unwrap();
        assert!(rootfs.join("etc/keep.txt").exists());
        assert!(!rootfs.join("etc/old.txt").exists());

        // Path traversal check
        assert!(sanitize_rel_path(Path::new("../escape.txt")).is_err());
        assert!(sanitize_rel_path(Path::new("a/../../escape.txt")).is_err());
    }

    #[test]
    fn layer_unpack_handles_opaque_whiteouts_hardlinks_symlinks_and_readonly_overwrites() {
        let tmp = TempDir::new().unwrap();
        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();

        // Layer 1: read-only dir & file, absolute symlink (usrmerge-like), out-of-order hardlink.
        let l1 = tmp.path().join("l1.tar.gz");
        {
            let enc = GzEncoder::new(File::create(&l1).unwrap(), Compression::fast());
            let mut b = Builder::new(enc);
            append_dir(&mut b, "usr/bin", 0o555);
            // Hardlink appears BEFORE its target in the archive.
            append_hardlink(&mut b, "usr/bin/sh", "usr/bin/busybox");
            append_file(&mut b, "usr/bin/busybox", b"#!/bin/sh\necho ok\n", 0o555);
            // Absolute symlink inside rootfs (must resolve inside rootfs, never host /usr/bin).
            append_symlink(&mut b, "bin", "/usr/bin");
            append_file(&mut b, "var/cache/a.txt", b"old-a", 0o444);
            append_file(&mut b, "var/cache/b.txt", b"old-b", 0o444);
            append_symlink(&mut b, "etc/link", "nonexistent-target");
            b.into_inner().unwrap().finish().unwrap();
        }
        // Pass gzip=false to verify gzip magic-byte auto-detection as well.
        unpack_layer_tar(&l1, &rootfs, false).unwrap();

        assert_eq!(
            fs::read_to_string(rootfs.join("usr/bin/sh")).unwrap(),
            "#!/bin/sh\necho ok\n"
        );
        assert_eq!(
            fs::read_link(rootfs.join("bin")).unwrap(),
            PathBuf::from("/usr/bin")
        );
        assert!(fs::symlink_metadata(rootfs.join("etc/link")).is_ok());

        // Layer 2: write through absolute symlink 'bin/tool', overwrite read-only file,
        // replace dangling symlink, and apply opaque whiteout to var/cache.
        let l2 = tmp.path().join("l2.tar");
        {
            let mut b = Builder::new(File::create(&l2).unwrap());
            append_file(&mut b, "bin/tool", b"tool-bin", 0o755);
            append_file(&mut b, "usr/bin/busybox", b"updated-busybox", 0o755);
            append_symlink(&mut b, "etc/link", "/usr/bin/tool");
            append_file(&mut b, "var/cache/.wh..wh..opq", b"", 0o644);
            append_file(&mut b, "var/cache/fresh.txt", b"new", 0o644);
            b.into_inner().unwrap();
        }
        unpack_layer_tar(&l2, &rootfs, false).unwrap();

        // bin/tool must land inside rootfs/usr/bin/tool (not host /usr/bin/tool).
        assert_eq!(
            fs::read_to_string(rootfs.join("usr/bin/tool")).unwrap(),
            "tool-bin"
        );
        assert_eq!(
            fs::read_to_string(rootfs.join("usr/bin/busybox")).unwrap(),
            "updated-busybox"
        );
        assert_eq!(
            fs::read_link(rootfs.join("etc/link")).unwrap(),
            PathBuf::from("/usr/bin/tool")
        );
        assert!(!rootfs.join("var/cache/a.txt").exists());
        assert!(!rootfs.join("var/cache/b.txt").exists());
        assert_eq!(
            fs::read_to_string(rootfs.join("var/cache/fresh.txt")).unwrap(),
            "new"
        );

        // Make tree writable so TempDir cleanup succeeds on read-only dirs.
        make_tree_writable(&rootfs);
    }

    #[test]
    fn staging_finalization_is_atomic_and_cleans_up_on_drop() {
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("rootfs-abc");

        // Uncommitted guard cleans up staging dir on drop.
        let abandoned = tmp.path().join("rootfs-abc.tmp-1");
        fs::create_dir_all(&abandoned).unwrap();
        {
            let _guard = StagingGuard::new(abandoned.clone());
        }
        assert!(!abandoned.exists());

        // Committed finalization moves staging -> target with marker.
        let staging1 = tmp.path().join("rootfs-abc.tmp-2");
        fs::create_dir_all(&staging1).unwrap();
        fs::write(staging1.join("hello.txt"), b"ok").unwrap();
        let mut g1 = StagingGuard::new(staging1.clone());
        finalize_staged_rootfs(&mut g1, &target).unwrap();
        assert!(!staging1.exists());
        assert!(target.join(UNPACKED_MARKER_FILE).exists());
        assert_eq!(fs::read_to_string(target.join("hello.txt")).unwrap(), "ok");

        // Second concurrent finalization sees existing marker and cleans up its duplicate staging.
        let staging2 = tmp.path().join("rootfs-abc.tmp-3");
        fs::create_dir_all(&staging2).unwrap();
        {
            let mut g2 = StagingGuard::new(staging2.clone());
            finalize_staged_rootfs(&mut g2, &target).unwrap();
        }
        assert!(!staging2.exists());
        assert!(target.join(UNPACKED_MARKER_FILE).exists());
    }
}

/// Kernel fast-path used by `fast_copy_file`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastCopyMethod {
    /// Zero-copy copy-on-write reflink via Linux `FICLONE` ioctl (XFS/Btrfs/bcachefs).
    Ficlone,
    /// In-kernel copy via Linux `copy_file_range(2)` without userspace buffer bounce.
    CopyFileRange,
    /// Portable userspace `io::copy` fallback.
    UserspaceCopy,
}

/// Copies a regular file from `src` to `dst` using the fastest kernel path available:
/// Linux `FICLONE` reflink ioctl -> `copy_file_range(2)` -> userspace `io::copy`.
pub fn fast_copy_file(src: &Path, dst: &Path) -> io::Result<(u64, FastCopyMethod)> {
    #[cfg(target_os = "linux")]
    {
        use std::io::{Seek, SeekFrom};
        use std::os::fd::AsRawFd;

        // Linux <linux/fs.h>: #define FICLONE _IOW(0x94, 9, int) == 0x40049409
        const FICLONE: libc::c_ulong = 0x4004_9409;

        let mut src_file = File::open(src)?;
        let src_len = src_file.metadata()?.len();
        let mut dst_file = File::create(dst)?;

        // 1. Try instant CoW reflink via FICLONE.
        // SAFETY: Both fds are valid open regular files; FICLONE takes src_fd as c_int.
        let clone_rc = unsafe {
            libc::ioctl(
                dst_file.as_raw_fd(),
                FICLONE as libc::Ioctl,
                src_file.as_raw_fd(),
            )
        };
        if clone_rc == 0 {
            return Ok((src_len, FastCopyMethod::Ficlone));
        }

        // 2. Try in-kernel copy_file_range(2).
        let mut copied: u64 = 0;
        let mut cfr_failed = false;
        while copied < src_len {
            let remaining = (src_len - copied).min(usize::MAX as u64) as usize;
            // SAFETY: Valid open fds with null offsets (kernel advances file offsets).
            let n = unsafe {
                libc::copy_file_range(
                    src_file.as_raw_fd(),
                    std::ptr::null_mut(),
                    dst_file.as_raw_fd(),
                    std::ptr::null_mut(),
                    remaining,
                    0,
                )
            };
            if n > 0 {
                copied = copied.saturating_add(n as u64);
            } else if n == 0 {
                break;
            } else {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                cfr_failed = true;
                break;
            }
        }
        if !cfr_failed && copied == src_len {
            return Ok((copied, FastCopyMethod::CopyFileRange));
        }

        // 3. Portable userspace fallback (rewind and truncate cleanly).
        src_file.seek(SeekFrom::Start(0))?;
        dst_file.seek(SeekFrom::Start(0))?;
        dst_file.set_len(0)?;
        let n = io::copy(&mut src_file, &mut dst_file)?;
        Ok((n, FastCopyMethod::UserspaceCopy))
    }

    #[cfg(not(target_os = "linux"))]
    {
        let n = fs::copy(src, dst)?;
        Ok((n, FastCopyMethod::UserspaceCopy))
    }
}

#[cfg(test)]
mod fast_copy_tests {
    use super::*;

    #[test]
    fn fast_copy_file_preserves_exact_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("layer.blob");
        let dst = tmp.path().join("layer.copy");
        let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
        fs::write(&src, &payload).unwrap();

        let (bytes, method) = fast_copy_file(&src, &dst).unwrap();
        assert_eq!(bytes, payload.len() as u64);
        assert_eq!(fs::read(&dst).unwrap(), payload);
        #[cfg(target_os = "linux")]
        assert!(matches!(
            method,
            FastCopyMethod::Ficlone | FastCopyMethod::CopyFileRange | FastCopyMethod::UserspaceCopy
        ));
    }

    #[test]
    fn signed_image_content_must_match_manifest_digest() {
        let parsed = ImageRef::parse("ghcr.io/tachyk/tachyk:latest").unwrap();
        let content = b"signed layer";
        let expected = crate::image_signature::manifest_digest(content);
        assert!(verify_image_content(&parsed, "image layer", content, &expected).is_ok());
        assert!(
            verify_image_content(&parsed, "image layer", b"modified layer", &expected).is_err()
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("layer");
        fs::write(&path, content).unwrap();
        assert_eq!(file_manifest_digest(&path).unwrap(), expected);
        fs::write(&path, b"modified layer").unwrap();
        assert_ne!(file_manifest_digest(&path).unwrap(), expected);
    }

    #[tokio::test]
    async fn enforce_image_signature_verifies_real_referrers_tag_fallback_and_rejects_unsigned() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        const REAL_DIGEST: &str =
            "sha256:be47cf91bf281ea7cedd71b195fafbf3abcadf3e02b7cb9eb13c6aaae5335fa0";
        const REF_INDEX: &[u8] = include_bytes!("../testdata/cosign-v3-real/referrers-index.json");
        const REF_MANIFEST: &[u8] =
            include_bytes!("../testdata/cosign-v3-real/referrer-manifest.json");
        const BUNDLE_BLOB: &[u8] =
            include_bytes!("../testdata/cosign-v3-real/sigstore-bundle.json");

        let ref_manifest_digest = crate::image_signature::manifest_digest(REF_MANIFEST);
        let bundle_blob_digest = crate::image_signature::manifest_digest(BUNDLE_BLOB);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let ref_tag_path = format!(
                "/v2/tachyk/tachyk/manifests/sha256-{}",
                &REAL_DIGEST["sha256:".len()..]
            );
            let ref_manifest_path = format!("/v2/tachyk/tachyk/manifests/{ref_manifest_digest}");
            let bundle_blob_path = format!("/v2/tachyk/tachyk/blobs/{bundle_blob_digest}");
            for _ in 0..10 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .split('?')
                    .next()
                    .unwrap_or("");
                let (status, ctype, body): (&str, &str, &[u8]) = if path == ref_tag_path {
                    (
                        "200 OK",
                        "application/vnd.oci.image.index.v1+json",
                        REF_INDEX,
                    )
                } else if path == ref_manifest_path {
                    (
                        "200 OK",
                        "application/vnd.oci.image.manifest.v1+json",
                        REF_MANIFEST,
                    )
                } else if path == bundle_blob_path {
                    (
                        "200 OK",
                        "application/vnd.dev.sigstore.bundle.v0.3+json",
                        BUNDLE_BLOB,
                    )
                } else {
                    ("404 Not Found", "application/json", b"{}")
                };
                let hdr = format!(
                    "HTTP/1.1 {status}
Content-Type: {ctype}
Content-Length: {}
Connection: close

",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(body).await;
                let _ = sock.shutdown().await;
            }
        });

        let client = reqwest::Client::new();
        let parsed = ImageRef::parse("ghcr.io/tachyk/tachyk:main").unwrap();
        let mirror = format!("http://{addr}");
        let mut token = None;

        // 1. Valid real published Cosign v3 signature (Referrers API returns 404 -> falls back to sha256-<hex> tag)
        enforce_image_signature(
            &client,
            &parsed,
            Some(&mirror),
            Some(REAL_DIGEST),
            &mut token,
        )
        .await
        .expect("real published Cosign v3 referrer bundle must verify via mirror");

        // 2. Missing signature for an unsigned digest fails closed
        let unsigned_digest =
            "sha256:0000000000000000000000000000000000000000000000000000000000000000";
        let err = enforce_image_signature(
            &client,
            &parsed,
            Some(&mirror),
            Some(unsigned_digest),
            &mut token,
        )
        .await
        .expect_err("unsigned ghcr.io/tachyk image must be refused");
        assert!(
            err.to_string().contains("signature"),
            "unexpected error: {err}"
        );

        server.abort();
    }
}
