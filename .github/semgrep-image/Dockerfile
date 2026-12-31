# Official Semgrep container image (non-root variant) used by the required "Custom Semgrep security rules" job.
# scripts/run-semgrep-image.sh reads the digest-pinned reference below and exports the
# image filesystem with crane, because the self-hosted runners have no Docker daemon.
# Dependabot proposes digest updates for this file (docker ecosystem, directory /.github/semgrep-image).
FROM docker.io/semgrep/semgrep:1.158.0-nonroot@sha256:258d1668010c7c44e8769c8c20cf28c119f721a9198f6488a64f43f7423fd282

# The image runs as the unprivileged semgrep user (uid 1000).
USER semgrep
