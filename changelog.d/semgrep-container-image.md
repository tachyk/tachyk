section: Security

- **Semgrep gate**: The required custom Semgrep rules job runs Semgrep from the official container image pinned by digest instead of installing Semgrep and its Python dependencies with pip. The hash-locked `semgrep-requirements.txt` file is removed, which removes the Dependabot alerts reported for its pinned Python packages.
