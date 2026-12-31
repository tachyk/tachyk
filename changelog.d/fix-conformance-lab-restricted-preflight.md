section: Fixed

- **Conformance lab**: The DNS preflight pod now satisfies the default Pod Security `restricted` profile (`runAsNonRoot`, `runAsUser: 65534`, `allowPrivilegeEscalation: false`, capabilities dropped, `RuntimeDefault` seccomp), so the nightly conformance run reaches `hydrophone` instead of stopping when the API rejects the preflight pod.
