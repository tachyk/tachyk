section: Security

- **CI workflows**: CI, release, reproducible-build, and Terraform sync checkouts no longer persist GitHub credentials. Release scripts read build matrix values from environment variables, repeated release runs for the same tag are serialized, and Semgrep and its dependencies are installed with required hash verification.
