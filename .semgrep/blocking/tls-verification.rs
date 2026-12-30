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
