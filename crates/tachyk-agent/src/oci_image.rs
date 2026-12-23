use flate2::read::GzDecoder;
use serde::Deserialize;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use tar::Archive;
use thiserror::Error;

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
    layers: Option<Vec<LayerDescriptor>>,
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

/// Pulls an OCI/Docker v2 image into `cache_dir` and unpacks its layers into
/// `<cache_dir>/rootfs/<digest_or_key>`, returning the unpacked rootfs path.
pub async fn pull_image(image_ref: &str, cache_dir: &Path) -> Result<PathBuf, ImageError> {
    let parsed = ImageRef::parse(image_ref)?;
    let blobs_dir = cache_dir.join("blobs").join("sha256");
    let rootfs_base = cache_dir.join("rootfs");
    fs::create_dir_all(&blobs_dir)?;
    fs::create_dir_all(&rootfs_base)?;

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
    let manifest_url = format!(
        "{scheme}://{}/v2/{}/manifests/{}",
        parsed.registry, parsed.repository, parsed.reference
    );
    let resp = get_with_auth(&client, &manifest_url, Some(accept_manifest), &mut token).await?;
    let mut manifest_digest = resp
        .headers()
        .get("docker-content-digest")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let mut doc: ManifestOrIndex = resp.json().await?;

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
        let sub_url = format!(
            "{scheme}://{}/v2/{}/manifests/{}",
            parsed.registry, parsed.repository, chosen.digest
        );
        let sub_resp = get_with_auth(&client, &sub_url, Some(accept_manifest), &mut token).await?;
        manifest_digest = Some(chosen.digest);
        doc = sub_resp.json().await?;
    }

    let rootfs_key = manifest_digest
        .as_deref()
        .and_then(|d| d.strip_prefix("sha256:"))
        .map(ToString::to_string)
        .unwrap_or_else(|| parsed.cache_key());
    let rootfs_dir = rootfs_base.join(&rootfs_key);
    let marker = rootfs_dir.join(".tachyk_unpacked");
    if marker.exists() {
        return Ok(rootfs_dir);
    }

    let staging = rootfs_base.join(format!("{rootfs_key}.tmp-{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)?;

    let layers = doc.layers.unwrap_or_default();
    for layer in &layers {
        let hex = layer
            .digest
            .strip_prefix("sha256:")
            .unwrap_or(&layer.digest);
        let blob_path = blobs_dir.join(hex);
        if !blob_path.exists() {
            let blob_url = format!(
                "{scheme}://{}/v2/{}/blobs/{}",
                parsed.registry, parsed.repository, layer.digest
            );
            let blob_resp = get_with_auth(&client, &blob_url, None, &mut token).await?;
            let bytes = blob_resp.bytes().await?;
            let tmp_blob = blobs_dir.join(format!("{hex}.part-{}", std::process::id()));
            let mut f = File::create(&tmp_blob)?;
            f.write_all(&bytes)?;
            fs::rename(&tmp_blob, &blob_path)?;
        }

        let is_gzip = layer
            .media_type
            .as_deref()
            .is_none_or(|m| m.contains("gzip") || m.ends_with("+gzip"));
        unpack_layer_tar(&blob_path, &staging, is_gzip)?;
    }

    File::create(staging.join(".tachyk_unpacked"))?;
    let _ = fs::remove_dir_all(&rootfs_dir);
    fs::rename(&staging, &rootfs_dir)?;
    Ok(rootfs_dir)
}

/// Safely unpacks a single OCI tar (or tar.gz) layer into `dest`, rejecting path traversal
/// (`..`, absolute escape) and applying OCI whiteout files (`.wh.<name>` and `.wh..wh..opq`).
pub fn unpack_layer_tar(tar_path: &Path, dest: &Path, gzip: bool) -> Result<(), ImageError> {
    let file = File::open(tar_path)?;
    if gzip {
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

fn unpack_archive<R: io::Read>(mut archive: Archive<R>, dest: &Path) -> Result<(), ImageError> {
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let raw_path = entry.path()?.into_owned();
        let rel = sanitize_rel_path(&raw_path)?;
        if rel.as_os_str().is_empty() {
            continue;
        }

        if let Some(fname) = rel.file_name().and_then(|n| n.to_str()) {
            let parent_dir = rel
                .parent()
                .map(|p| dest.join(p))
                .unwrap_or_else(|| dest.to_path_buf());
            if fname == ".wh..wh..opq" {
                if parent_dir.is_dir() {
                    for child in fs::read_dir(&parent_dir)? {
                        let c = child?;
                        let p = c.path();
                        if p.is_dir() {
                            let _ = fs::remove_dir_all(&p);
                        } else {
                            let _ = fs::remove_file(&p);
                        }
                    }
                }
                continue;
            }
            if let Some(deleted) = fname.strip_prefix(".wh.") {
                let target = parent_dir.join(deleted);
                if target.is_dir() {
                    let _ = fs::remove_dir_all(&target);
                } else {
                    let _ = fs::remove_file(&target);
                }
                continue;
            }
        }

        let out_path = dest.join(&rel);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        entry.unpack(&out_path)?;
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

    fn append_file<W: Write>(b: &mut Builder<W>, path: &str, data: &[u8]) {
        let mut h = Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, path, data).unwrap();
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
            append_file(&mut b, "etc/keep.txt", b"hello");
            append_file(&mut b, "etc/old.txt", b"obsolete");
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
            append_file(&mut b, "etc/.wh.old.txt", b"");
            b.into_inner().unwrap().finish().unwrap();
        }
        unpack_layer_tar(&l2, &rootfs, true).unwrap();
        assert!(rootfs.join("etc/keep.txt").exists());
        assert!(!rootfs.join("etc/old.txt").exists());

        // Path traversal check
        assert!(sanitize_rel_path(Path::new("../escape.txt")).is_err());
        assert!(sanitize_rel_path(Path::new("a/../../escape.txt")).is_err());
    }
}
