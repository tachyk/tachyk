section: Security

- **CI Rustup fallback**: When Rustup is missing on a Linux runner, the isolation
  action uses Rustup 1.29.4 only after verifying its pinned SHA-256 checksum.
  This preserves verified Rustup installation for release and CodeQL jobs.
