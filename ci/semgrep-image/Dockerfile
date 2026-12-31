# Official Semgrep container image (non-root variant) used by the required "Custom Semgrep security rules" job.
# scripts/run-semgrep-image.sh reads the digest-pinned reference below and exports the
# image filesystem with crane, because the self-hosted runners have no Docker daemon.
# Dependabot proposes digest updates for this file (docker ecosystem, directory /ci/semgrep-image).
FROM docker.io/semgrep/semgrep:1.189.0-nonroot@sha256:53864f6c866bafe12fb1563940bae79512eef9fa910c5ffd560cb9465ca3a34e

# The image runs as the unprivileged semgrep user (uid 1000).
USER semgrep
