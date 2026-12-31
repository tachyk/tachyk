# Official Semgrep container image used by the required "Custom Semgrep security rules" job.
# scripts/run-semgrep-image.sh reads the digest-pinned reference below and exports the
# image filesystem with crane, because the self-hosted runners have no Docker daemon.
# Dependabot proposes digest updates for this file (docker ecosystem, directory /.github/semgrep-image).
FROM docker.io/semgrep/semgrep:1.158.0@sha256:4ab005ee3809eb0af25e76bc9e1369f4ea0861daf4f947a2741ac5d9292c7565
