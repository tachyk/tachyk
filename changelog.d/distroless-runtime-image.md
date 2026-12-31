section: Security

- **Distroless container image**: The published container image now uses a digest-pinned distroless Debian 13 runtime without a shell or package manager, removing most operating system packages with known vulnerabilities. It still runs as the non-root tachyk user (uid 65532).
