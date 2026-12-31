section: Fixed

- **CI tests**: The aggregated API redirect regression test uses an in-process Rust TLS server and certificates, and the offline Trivy regression tests run directly from Rust. Neither test requires Python or the OpenSSL command on CI runners.
