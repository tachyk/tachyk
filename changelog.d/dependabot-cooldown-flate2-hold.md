section: Security

- **Dependency update policy**: Dependabot waits 7 days after a release before opening version updates, and 14 days for major versions; security updates are not delayed. Dependabot does not propose flate2 1.2.0 or later, and cargo-deny blocks sirocco and adler32furious in the workspace and fuzz targets pending a supply-chain review.
