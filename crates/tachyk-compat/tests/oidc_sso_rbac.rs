//! Live end-to-end integration tests for OIDC / SSO JWT authentication and
//! Kubernetes RBAC User/Group subject enforcement against the HTTP compatibility shim.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize, PublicKeyComponents};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tachyk_compat::http_shim::{
    HttpAuthConfig, HttpShimConfig, serve_k8s_http_on_listener_with_config,
};
use tachyk_security::{OidcAuthenticator, OidcConfig, RbacEngine};
use tachyk_store::{Store, StoreConfig};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::RwLock;

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn sign_rs256(kp: &RsaKeyPair, kid: &str, payload: &Value) -> String {
    let header = json!({ "alg": "RS256", "typ": "JWT", "kid": kid });
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
    let input = format!("{h}.{p}");
    let mut sig = vec![0u8; kp.public_modulus_len()];
    let rng = SystemRandom::new();
    kp.sign(&RSA_PKCS1_SHA256, &rng, input.as_bytes(), &mut sig)
        .unwrap();
    let s = URL_SAFE_NO_PAD.encode(&sig);
    format!("{input}.{s}")
}

fn rsa_jwk(kp: &RsaKeyPair, kid: &str) -> Value {
    let comps: PublicKeyComponents<Vec<u8>> = kp.public_key().into();
    json!({
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": URL_SAFE_NO_PAD.encode(&comps.n),
        "e": URL_SAFE_NO_PAD.encode(&comps.e),
    })
}

fn sign_es256(kp: &EcdsaKeyPair, kid: &str, payload: &Value) -> String {
    let header = json!({ "alg": "ES256", "typ": "JWT", "kid": kid });
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
    let input = format!("{h}.{p}");
    let rng = SystemRandom::new();
    let sig = kp.sign(&rng, input.as_bytes()).unwrap();
    let s = URL_SAFE_NO_PAD.encode(sig.as_ref());
    format!("{input}.{s}")
}

fn es256_jwk(kp: &EcdsaKeyPair, kid: &str) -> Value {
    let pub_bytes = kp.public_key().as_ref();
    assert_eq!(pub_bytes.len(), 65);
    assert_eq!(pub_bytes[0], 0x04);
    json!({
        "kty": "EC",
        "crv": "P-256",
        "use": "sig",
        "alg": "ES256",
        "kid": kid,
        "x": URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]),
        "y": URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]),
    })
}

async fn spawn_mock_oidc_provider(
    jwks_state: Arc<RwLock<Value>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    let issuer_clone = issuer.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let jwks_state = jwks_state.clone();
            let issuer = issuer_clone.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, body) = match path {
                    "/.well-known/openid-configuration" => (
                        "200 OK",
                        serde_json::to_string(&json!({
                            "issuer": issuer,
                            "jwks_uri": format!("{issuer}/jwks.json"),
                        }))
                        .unwrap(),
                    ),
                    "/jwks.json" => {
                        let doc = jwks_state.read().await.clone();
                        ("200 OK", serde_json::to_string(&doc).unwrap())
                    }
                    _ => ("404 Not Found", "{}".to_string()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    (issuer, handle)
}

#[tokio::test]
async fn oidc_sso_rbac_group_enforcement_and_live_key_rotation() {
    let rng = SystemRandom::new();
    let rsa_kp = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
    let ec_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let ec_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, ec_pkcs8.as_ref()).unwrap();

    let jwks_state = Arc::new(RwLock::new(json!({
        "keys": [rsa_jwk(&rsa_kp, "rsa-k1")]
    })));
    let (issuer, oidc_server) = spawn_mock_oidc_provider(jwks_state.clone()).await;

    let mut oidc_cfg = OidcConfig::new(&issuer, "tachyk-kubectl");
    oidc_cfg.username_claim = "email".to_string();
    oidc_cfg.username_prefix = Some("oidc:".to_string());
    oidc_cfg.groups_claim = Some("groups".to_string());
    oidc_cfg.groups_prefix = Some("oidc:".to_string());
    oidc_cfg.required_claims = vec![("tenant".to_string(), "acme".to_string())];
    oidc_cfg.jwks_min_refresh_interval = Duration::from_millis(10);
    let oidc = Arc::new(OidcAuthenticator::new(oidc_cfg).unwrap());

    let dir = TempDir::new().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let rbac = RbacEngine::with_default_roles();
    let mut static_tokens = HashMap::new();
    static_tokens.insert("tok-bootstrap-admin".to_string(), "admin".to_string());

    let shim_cfg = HttpShimConfig {
        auth: Some(HttpAuthConfig {
            rbac,
            bearer_tokens: static_tokens,
            trust_remote_user: false,
            oidc: Some(oidc),
        }),
        ..HttpShimConfig::default()
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let shim_handle = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener_with_config(listener, store, shim_cfg, async move {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    let client = reqwest::Client::new();
    let base_url = format!("http://{api_addr}");
    let admin_auth = "Bearer tok-bootstrap-admin";

    // Bootstrap namespaces and RBAC objects using static admin token.
    for ns in ["team-a", "team-b"] {
        let resp = client
            .post(format!("{base_url}/api/v1/namespaces"))
            .header("Authorization", admin_auth)
            .json(&json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": { "name": ns }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 201);
    }

    // ClusterRole + ClusterRoleBinding for Group oidc:platform-admins
    let resp = client
        .post(format!(
            "{base_url}/apis/rbac.authorization.k8s.io/v1/clusterroles"
        ))
        .header("Authorization", admin_auth)
        .json(&json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": { "name": "cm-cluster-admin" },
            "rules": [{
                "apiGroups": [""],
                "resources": ["configmaps"],
                "verbs": ["get", "list", "create", "update", "delete"]
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);

    let resp = client
        .post(format!(
            "{base_url}/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"
        ))
        .header("Authorization", admin_auth)
        .json(&json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": { "name": "bind-platform-admins" },
            "subjects": [{
                "kind": "Group",
                "name": "oidc:platform-admins",
                "apiGroup": "rbac.authorization.k8s.io"
            }],
            "roleRef": {
                "kind": "ClusterRole",
                "name": "cm-cluster-admin",
                "apiGroup": "rbac.authorization.k8s.io"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);

    // Namespaced Role + RoleBinding in team-a for Group oidc:team-a-devs (no delete!)
    let resp = client
        .post(format!(
            "{base_url}/apis/rbac.authorization.k8s.io/v1/namespaces/team-a/roles"
        ))
        .header("Authorization", admin_auth)
        .json(&json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": { "name": "team-a-cm-editor", "namespace": "team-a" },
            "rules": [{
                "apiGroups": [""],
                "resources": ["configmaps"],
                "verbs": ["get", "list", "create"]
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);

    let resp = client
        .post(format!(
            "{base_url}/apis/rbac.authorization.k8s.io/v1/namespaces/team-a/rolebindings"
        ))
        .header("Authorization", admin_auth)
        .json(&json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": { "name": "bind-team-a-devs", "namespace": "team-a" },
            "subjects": [{
                "kind": "Group",
                "name": "oidc:team-a-devs",
                "apiGroup": "rbac.authorization.k8s.io"
            }],
            "roleRef": {
                "kind": "Role",
                "name": "team-a-cm-editor",
                "apiGroup": "rbac.authorization.k8s.io"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);

    // Namespaced Role + RoleBinding in team-b for User oidc:carol@acme.io
    let resp = client
        .post(format!(
            "{base_url}/apis/rbac.authorization.k8s.io/v1/namespaces/team-b/roles"
        ))
        .header("Authorization", admin_auth)
        .json(&json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": { "name": "team-b-secret-reader", "namespace": "team-b" },
            "rules": [{
                "apiGroups": [""],
                "resources": ["secrets"],
                "verbs": ["get", "list"]
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);

    let resp = client
        .post(format!(
            "{base_url}/apis/rbac.authorization.k8s.io/v1/namespaces/team-b/rolebindings"
        ))
        .header("Authorization", admin_auth)
        .json(&json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": { "name": "bind-carol", "namespace": "team-b" },
            "subjects": [{
                "kind": "User",
                "name": "oidc:carol@acme.io",
                "apiGroup": "rbac.authorization.k8s.io"
            }],
            "roleRef": {
                "kind": "Role",
                "name": "team-b-secret-reader",
                "apiGroup": "rbac.authorization.k8s.io"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);

    let now = now_unix();

    // 1. Valid RS256 OIDC JWT in platform-admins group -> allowed by ClusterRoleBinding
    let alice_jwt = sign_rs256(
        &rsa_kp,
        "rsa-k1",
        &json!({
            "iss": issuer,
            "sub": "sub-alice",
            "aud": ["tachyk-kubectl"],
            "email": "alice@acme.io",
            "email_verified": true,
            "groups": ["platform-admins"],
            "tenant": "acme",
            "exp": now + 600,
        }),
    );
    let resp = client
        .post(format!("{base_url}/api/v1/namespaces/default/configmaps"))
        .header("Authorization", format!("Bearer {alice_jwt}"))
        .json(&json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "app-cfg", "namespace": "default" },
            "data": { "env": "prod" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);

    // 2. Valid RS256 OIDC JWT in team-a-devs group -> allowed in team-a, denied in team-b and on DELETE
    let bob_jwt = sign_rs256(
        &rsa_kp,
        "rsa-k1",
        &json!({
            "iss": issuer,
            "sub": "sub-bob",
            "aud": "tachyk-kubectl",
            "email": "bob@acme.io",
            "groups": ["team-a-devs"],
            "tenant": "acme",
            "exp": now + 600,
        }),
    );
    let resp = client
        .post(format!("{base_url}/api/v1/namespaces/team-a/configmaps"))
        .header("Authorization", format!("Bearer {bob_jwt}"))
        .json(&json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "dev-cfg", "namespace": "team-a" },
            "data": { "mode": "dev" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);

    let resp = client
        .get(format!(
            "{base_url}/api/v1/namespaces/team-a/configmaps/dev-cfg"
        ))
        .header("Authorization", format!("Bearer {bob_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    // Denied verb (DELETE in team-a)
    let resp = client
        .delete(format!(
            "{base_url}/api/v1/namespaces/team-a/configmaps/dev-cfg"
        ))
        .header("Authorization", format!("Bearer {bob_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 403);

    // Denied namespace (GET in team-b)
    let resp = client
        .get(format!("{base_url}/api/v1/namespaces/team-b/configmaps"))
        .header("Authorization", format!("Bearer {bob_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 403);

    // 3. User-subject RoleBinding for oidc:carol@acme.io
    let carol_jwt = sign_rs256(
        &rsa_kp,
        "rsa-k1",
        &json!({
            "iss": issuer,
            "sub": "sub-carol",
            "aud": "tachyk-kubectl",
            "email": "carol@acme.io",
            "groups": [],
            "tenant": "acme",
            "exp": now + 600,
        }),
    );
    let resp = client
        .get(format!("{base_url}/api/v1/namespaces/team-b/secrets"))
        .header("Authorization", format!("Bearer {carol_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    let resp = client
        .get(format!("{base_url}/api/v1/namespaces/team-a/secrets"))
        .header("Authorization", format!("Bearer {carol_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 403);

    // 3b. SelfSubjectAccessReview (kubectl auth can-i) evaluates OIDC groups accurately
    let resp = client
        .post(format!(
            "{base_url}/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"
        ))
        .header("Authorization", format!("Bearer {bob_jwt}"))
        .json(&json!({
            "apiVersion": "authorization.k8s.io/v1",
            "kind": "SelfSubjectAccessReview",
            "spec": {
                "resourceAttributes": {
                    "namespace": "team-a",
                    "verb": "create",
                    "group": "",
                    "resource": "configmaps"
                }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    let ssar_ok: Value = resp.json().await.unwrap();
    assert_eq!(ssar_ok["status"]["allowed"], true);

    let resp = client
        .post(format!(
            "{base_url}/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"
        ))
        .header("Authorization", format!("Bearer {bob_jwt}"))
        .json(&json!({
            "apiVersion": "authorization.k8s.io/v1",
            "kind": "SelfSubjectAccessReview",
            "spec": {
                "resourceAttributes": {
                    "namespace": "team-b",
                    "verb": "get",
                    "group": "",
                    "resource": "configmaps"
                }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    let ssar_deny: Value = resp.json().await.unwrap();
    assert_eq!(ssar_deny["status"]["allowed"], false);

    // 4. TokenReview verifies OIDC JWT and returns mapped username + groups
    let resp = client
        .post(format!(
            "{base_url}/apis/authentication.k8s.io/v1/tokenreviews"
        ))
        .header("Authorization", admin_auth)
        .json(&json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": { "token": alice_jwt }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    let tr_body: Value = resp.json().await.unwrap();
    assert_eq!(tr_body["status"]["authenticated"], true);
    assert_eq!(tr_body["status"]["user"]["username"], "oidc:alice@acme.io");
    let tr_groups = tr_body["status"]["user"]["groups"].as_array().unwrap();
    assert!(tr_groups.iter().any(|g| g == "oidc:platform-admins"));
    assert!(tr_groups.iter().any(|g| g == "system:authenticated"));

    // 5. Invalid tokens must return 401 Unauthorized
    let expired_jwt = sign_rs256(
        &rsa_kp,
        "rsa-k1",
        &json!({
            "iss": issuer,
            "sub": "sub-alice",
            "aud": "tachyk-kubectl",
            "email": "alice@acme.io",
            "groups": ["platform-admins"],
            "tenant": "acme",
            "exp": now - 300,
        }),
    );
    let wrong_aud_jwt = sign_rs256(
        &rsa_kp,
        "rsa-k1",
        &json!({
            "iss": issuer,
            "sub": "sub-alice",
            "aud": "wrong-client",
            "email": "alice@acme.io",
            "groups": ["platform-admins"],
            "tenant": "acme",
            "exp": now + 600,
        }),
    );
    let wrong_iss_jwt = sign_rs256(
        &rsa_kp,
        "rsa-k1",
        &json!({
            "iss": "https://untrusted.example.com",
            "sub": "sub-alice",
            "aud": "tachyk-kubectl",
            "email": "alice@acme.io",
            "groups": ["platform-admins"],
            "tenant": "acme",
            "exp": now + 600,
        }),
    );
    let missing_req_jwt = sign_rs256(
        &rsa_kp,
        "rsa-k1",
        &json!({
            "iss": issuer,
            "sub": "sub-alice",
            "aud": "tachyk-kubectl",
            "email": "alice@acme.io",
            "groups": ["platform-admins"],
            "exp": now + 600,
        }),
    );
    let jwt_parts: Vec<&str> = alice_jwt.split('.').collect();
    let mut sig_bytes = URL_SAFE_NO_PAD.decode(jwt_parts[2]).unwrap();
    sig_bytes[0] ^= 0xff;
    let tampered_jwt = format!(
        "{}.{}.{}",
        jwt_parts[0],
        jwt_parts[1],
        URL_SAFE_NO_PAD.encode(&sig_bytes)
    );

    for bad_tok in [
        expired_jwt,
        wrong_aud_jwt,
        wrong_iss_jwt,
        missing_req_jwt,
        tampered_jwt,
    ] {
        let resp = client
            .get(format!("{base_url}/api/v1/namespaces/default/configmaps"))
            .header("Authorization", format!("Bearer {bad_tok}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401);
    }

    // Unauthenticated request -> 401
    let resp = client
        .get(format!("{base_url}/api/v1/namespaces/default/configmaps"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);

    // 6. Live JWKS key rotation: rotate from RSA rsa-k1 to ECDSA P-256 ec-k2 without server restart
    {
        let mut w = jwks_state.write().await;
        *w = json!({
            "keys": [
                rsa_jwk(&rsa_kp, "rsa-k1"),
                es256_jwk(&ec_kp, "ec-k2"),
            ]
        });
    }
    let rotated_es256_jwt = sign_es256(
        &ec_kp,
        "ec-k2",
        &json!({
            "iss": issuer,
            "sub": "sub-alice",
            "aud": "tachyk-kubectl",
            "email": "alice@acme.io",
            "groups": ["platform-admins"],
            "tenant": "acme",
            "exp": now + 600,
        }),
    );
    let resp = client
        .get(format!(
            "{base_url}/api/v1/namespaces/default/configmaps/app-cfg"
        ))
        .header("Authorization", format!("Bearer {rotated_es256_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    let _ = shutdown_tx.send(());
    let _ = shim_handle.await;
    oidc_server.abort();
}
