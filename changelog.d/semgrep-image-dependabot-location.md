section: Fixed

- **Dependabot Docker updates**: The digest-pinned Semgrep image definition moved from `.github/semgrep-image/Dockerfile` to `ci/semgrep-image/Dockerfile`, so Dependabot can open Docker update pull requests for it again. GitHub rejects Dependabot updates to files under `.github/` outside the GitHub Actions ecosystem.
