fn bad_tls_client(builder: ClientBuilder) {
    // ruleid: tachyk-no-disabled-tls-verification
    let _ = builder.danger_accept_invalid_certs(true);
    // ruleid: tachyk-no-disabled-tls-verification
    let _ = builder.danger_accept_invalid_hostnames(true);
}

fn good_tls_client(builder: ClientBuilder) {
    // ok: tachyk-no-disabled-tls-verification
    let _ = builder.danger_accept_invalid_certs(false);
}

fn kubelet_compatible_unverified_https_probe_client(builder: ClientBuilder) {
    // ok: tachyk-no-disabled-tls-verification
    let _ = builder.danger_accept_invalid_certs(true);
    // ruleid: tachyk-no-disabled-tls-verification
    let _ = builder.danger_accept_invalid_hostnames(true);
}

fn verified_https_probe_client(builder: ClientBuilder) {
    // ruleid: tachyk-no-disabled-tls-verification
    let _ = builder.danger_accept_invalid_certs(true);
}
