//! S3 backup and restore against a local TLS mock whose certificate is issued by
//! a private (self-signed) CA.
//!
//! Without the CA the handshake must fail; with the CA file (config field
//! ca_file, CLI flag --s3-ca-file) or with the CA installed in the operating
//! system trust store (SSL_CERT_FILE) backup and restore must succeed.
//! Certificate verification is never disabled.

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tachyk_store::backup::{
    BackupOptions, BackupTarget, S3Client, S3ClientConfig, S3Credentials, create_backup,
    restore_backup,
};
use tachyk_store::{Store, StoreConfig};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

type Objects = Arc<Mutex<BTreeMap<String, Vec<u8>>>>;

struct TestCa {
    ca_pem: String,
    server_cert_pem: String,
    server_key_pem: String,
}

fn make_ca(name: &str) -> TestCa {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    ca_params.distinguished_name = dn;
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let srv_params =
        CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();
    TestCa {
        ca_pem: ca_cert.pem(),
        server_cert_pem: srv_cert.pem(),
        server_key_pem: srv_key.serialize_pem(),
    }
}

async fn handle(
    req: Request<Incoming>,
    objects: Objects,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let key = req.uri().path().trim_start_matches('/').to_string();
    let method = req.method().clone();
    let query = req.uri().query().unwrap_or("").to_string();
    let body = req
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    let mut resp = Response::builder();
    let payload = match method {
        Method::PUT => {
            objects.lock().insert(key, body.to_vec());
            Bytes::new()
        }
        Method::GET if query.contains("list-type") => {
            let guard = objects.lock();
            let mut xml = String::from("<?xml version=\"1.0\"?><ListBucketResult>");
            for (k, v) in guard.iter() {
                xml.push_str(&format!(
                    "<Contents><Key>{k}</Key><Size>{}</Size><LastModified>2026-12-29T00:00:00.000Z</LastModified></Contents>",
                    v.len()
                ));
            }
            xml.push_str("</ListBucketResult>");
            Bytes::from(xml)
        }
        Method::GET | Method::HEAD => match objects.lock().get(&key) {
            Some(v) => Bytes::from(v.clone()),
            None => {
                return Ok(resp
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::from(
                        "<Error><Code>NoSuchKey</Code></Error>",
                    )))
                    .unwrap());
            }
        },
        Method::DELETE => {
            objects.lock().remove(&key);
            resp = resp.status(StatusCode::NO_CONTENT);
            Bytes::new()
        }
        _ => Bytes::new(),
    };
    Ok(resp.body(Full::new(payload)).unwrap())
}

async fn start_tls_mock(ca: &TestCa) -> (String, Objects) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(ca.server_cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
    let key = PrivateKeyDer::from_pem_slice(ca.server_key_pem.as_bytes()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let objects: Objects = Arc::new(Mutex::new(BTreeMap::new()));
    let store = objects.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let store = store.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let svc = service_fn(move |req| handle(req, store.clone()));
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    (format!("https://localhost:{}", addr.port()), objects)
}

fn client(endpoint: &str, ca_file: Option<PathBuf>) -> S3Client {
    S3Client::new(
        S3ClientConfig {
            endpoint: Some(endpoint.to_string()),
            region: "us-east-1".into(),
            force_path_style: Some(true),
            timeout: Duration::from_secs(10),
            ca_file,
        },
        S3Credentials::new("AKIATESTCA", "secret-test-ca", None).unwrap(),
    )
    .unwrap()
}

fn populate_data_dir(dir: &Path) {
    let store = Store::open(dir, StoreConfig::default()).unwrap();
    store.put(b"hello".as_slice(), b"world".as_slice()).unwrap();
    drop(store);
}

async fn backup_and_restore(
    endpoint: &str,
    ca_file: Option<PathBuf>,
    tmp: &Path,
    objects: &Objects,
) {
    let trusted = client(endpoint, ca_file);
    let src = tmp.join("src");
    fs::create_dir_all(&src).unwrap();
    populate_data_dir(&src);
    let target = BackupTarget::parse("s3://backups/cluster/").unwrap();
    let summary = create_backup(&src, &target, &BackupOptions::default(), Some(&trusted))
        .await
        .expect("backup with trusted private CA");
    assert!(!objects.lock().is_empty(), "backup uploaded objects");

    let restored = tmp.join("restored");
    let location = BackupTarget::parse(&summary.destination).unwrap_or(target);
    restore_backup(&location, &restored, None, false, Some(&trusted))
        .await
        .expect("restore with trusted private CA");
    let store = Store::open(&restored, StoreConfig::default()).unwrap();
    assert_eq!(
        store.get(b"hello".as_slice()).unwrap().value.as_ref(),
        b"world".as_slice()
    );
}

#[tokio::test]
async fn private_ca_s3_backup_and_restore_with_ca_file() {
    let ca = make_ca("tachyk-test-private-ca");
    let (endpoint, objects) = start_tls_mock(&ca).await;
    let tmp = tempfile::tempdir().unwrap();
    let ca_path = tmp.path().join("private-ca.pem");
    fs::write(&ca_path, &ca.ca_pem).unwrap();

    // Without the private CA the TLS handshake must fail.
    let untrusted = client(&endpoint, None);
    let err = untrusted
        .put_object(
            "backups",
            "probe",
            b"x".to_vec(),
            "application/octet-stream",
        )
        .await
        .expect_err("private CA must not be trusted by default");
    let _ = err;

    backup_and_restore(&endpoint, Some(ca_path), tmp.path(), &objects).await;
}

#[tokio::test]
async fn unrelated_ca_file_does_not_trust_private_ca() {
    let ca = make_ca("tachyk-test-private-ca");
    let other = make_ca("tachyk-test-other-ca");
    let (endpoint, _) = start_tls_mock(&ca).await;
    let tmp = tempfile::tempdir().unwrap();
    let other_path = tmp.path().join("other-ca.pem");
    fs::write(&other_path, &other.ca_pem).unwrap();
    let c = client(&endpoint, Some(other_path));
    assert!(
        c.put_object(
            "backups",
            "probe",
            b"x".to_vec(),
            "application/octet-stream"
        )
        .await
        .is_err()
    );
}

#[test]
fn invalid_ca_file_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let bad = tmp.path().join("bad.pem");
    fs::write(&bad, "not a certificate").unwrap();
    assert!(
        S3Client::new(
            S3ClientConfig {
                ca_file: Some(bad),
                ..S3ClientConfig::default()
            },
            S3Credentials::new("a", "b", None).unwrap(),
        )
        .is_err(),
        "invalid PEM must be rejected"
    );

    let missing = tmp.path().join("missing.pem");
    assert!(
        S3Client::new(
            S3ClientConfig {
                ca_file: Some(missing),
                ..S3ClientConfig::default()
            },
            S3Credentials::new("a", "b", None).unwrap(),
        )
        .is_err()
    );
}

#[tokio::test]
async fn system_trust_store_ca_is_honored() {
    let ca = make_ca("tachyk-test-system-ca");
    let (endpoint, objects) = start_tls_mock(&ca).await;
    let tmp = tempfile::tempdir().unwrap();
    let bundle = tmp.path().join("system-bundle.pem");
    fs::write(&bundle, &ca.ca_pem).unwrap();

    assert!(
        client(&endpoint, None)
            .put_object(
                "backups",
                "probe",
                b"x".to_vec(),
                "application/octet-stream"
            )
            .await
            .is_err()
    );

    // The test binary runs tests on threads of one process; this is the only
    // test that reads SSL_CERT_FILE after setting it, and it restores it.
    unsafe { std::env::set_var("SSL_CERT_FILE", &bundle) };
    let direct = client(&endpoint, None)
        .put_object(
            "backups",
            "probe",
            b"x".to_vec(),
            "application/octet-stream",
        )
        .await;
    let roundtrip = if direct.is_ok() {
        let trusted = client(&endpoint, None);
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        populate_data_dir(&src);
        let target = BackupTarget::parse("s3://backups/cluster/").unwrap();
        let r = create_backup(&src, &target, &BackupOptions::default(), Some(&trusted)).await;
        let restored = tmp.path().join("restored");
        match r {
            Ok(summary) => {
                let location = BackupTarget::parse(&summary.destination).unwrap_or(target);
                restore_backup(&location, &restored, None, false, Some(&trusted))
                    .await
                    .map(|_| restored)
            }
            Err(e) => Err(e),
        }
    } else {
        direct.map(|_| PathBuf::new())
    };
    unsafe { std::env::remove_var("SSL_CERT_FILE") };
    let restored = roundtrip.expect("CA from SSL_CERT_FILE must be trusted");
    assert!(!objects.lock().is_empty());
    let store = Store::open(&restored, StoreConfig::default()).unwrap();
    assert_eq!(
        store.get(b"hello".as_slice()).unwrap().value.as_ref(),
        b"world".as_slice()
    );
}
