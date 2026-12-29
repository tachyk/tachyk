section: Fixed

- **Pod certificates**: PodCertificateRequests now include `spec.stubPKCS10Request`, so Kubernetes 1.38 signers can parse the request and issue the projected certificate.
