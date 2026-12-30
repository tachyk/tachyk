# Optional KMS v2 Providers (HashiCorp Vault & PKCS#11 / HSM)

On top of tachyk's envelope encryption for Kubernetes Secrets at rest (`LocalKekProvider` and `KmsV2UnixSocketProvider`), `tachyk-security` provides optional external KMS v2 providers behind Cargo feature flags:

## HashiCorp Vault Transit (`--features kms-vault`)

`VaultTransitKmsProvider` implements `KmsProvider` against HashiCorp Vault's Transit Secrets Engine (`/v1/<mount>/encrypt/<key>` and `/v1/<mount>/decrypt/<key>`):

- **AAD Binding**: Envelope AAD (resource key, provider, key ID, cipher) is passed as Vault Transit `context` so wrapped DEKs cannot be transplanted across secrets or namespaces.
- **Transport Security**: Enforces `https://` by default with optional custom CA PEM bundle (`ca_cert_pem`) never follows HTTP redirects (so `X-Vault-Token` cannot leak to another host), rejects userinfo in the address, limits `allow_insecure_http` to loopback addresses, and blocks cloud metadata and link-local SSRF targets (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, `metadata.google.internal`).
- **Health Checks**: Probes `/v1/sys/health` and reports KMS v2 status.

## PKCS#11 / HSM (`--features kms-pkcs11`)

`Pkcs11KmsProvider` implements `KmsProvider` over a pluggable `Pkcs11Backend` trait:

- **Dynamic PKCS#11 Loader**: `DynamicPkcs11Backend` loads OASIS PKCS#11 shared libraries (such as SoftHSM2, YubiHSM, or CloudHSM `.so` modules) and verifies the standard `C_GetFunctionList` entry point.
- **Software Token Backend**: `SoftPkcs11Backend` provides AES-256-GCM key wrapping with AAD binding for deterministic integration tests without physical HSM hardware.
