fn bad_defaults(bearer_tokens: Vec<String>, oidc_auth: Option<String>, tok: &str) {
    // ruleid: tachyk-no-default-auth-none
    let _cfg = HttpShimConfig {
        auth: None,
        ..Default::default()
    };

    // ruleid: tachyk-no-default-auth-none
    let _tls = tachyk_security::build_reloadable_optional_mtls_server_tls_config("a", "b", "c");

    // ruleid: tachyk-no-trust-remote-user-default
    let trust_remote_user = bearer_tokens.is_empty() && oidc_auth.is_none();

    // ruleid: tachyk-no-trust-remote-user-default
    let _auth = HttpAuthConfig {
        rbac,
        trust_remote_user: true,
    };

    // ruleid: tachyk-no-secret-logging
    println!("Join worker node: tachyk join --url 1.2.3.4:7443 --token {tok}");
}

fn good_defaults(tok_present: bool) {
    // ok: tachyk-no-default-auth-none
    let _cfg = HttpShimConfig {
        auth: Some(auth_cfg),
        ..Default::default()
    };

    // ok: tachyk-no-trust-remote-user-default
    let _auth = HttpAuthConfig {
        rbac,
        trust_remote_user: false,
    };

    // ok: tachyk-no-secret-logging
    println!("Join worker node: token configured = {tok_present}");
}

fn kubernetes_listener_with_required_auth(
    cert: &Path,
    key: &Path,
    ca: &Path,
    auth: &HttpAuthConfig,
) {
    // ok: tachyk-no-default-auth-none
    let _listener = build_kubernetes_listener_tls(cert, key, ca, auth);
}

// The only permitted optional client-certificate construction is inside the
// dedicated Kubernetes listener constructor, which requires an authenticator.
pub fn build_kubernetes_listener_tls(
    cert: &Path,
    key: &Path,
    ca: &Path,
    auth: &HttpAuthConfig,
) -> Result<KubernetesListenerTls, SecurityError> {
    let _required_request_auth = auth;
    // ok: tachyk-no-default-auth-none
    let (server_config, resolver) =
        tachyk_security::build_reloadable_optional_mtls_server_tls_config(cert, key, ca)?;
    Ok(KubernetesListenerTls {
        server_config,
        resolver,
    })
}
