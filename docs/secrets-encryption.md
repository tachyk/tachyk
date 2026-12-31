# Kubernetes Secrets Encryption at Rest

The `--k8s-http` server examples on this page use mutual TLS and authentication. Create the certificates once in `/var/lib/tachyk/pki` or replace these paths with the certificates of your cluster. Connect Kubernetes clients over HTTPS with credentials, and give node agents and CLI clients the matching certificate options. See [Kubernetes API Defaults](security-and-compat.md#kubernetes-api-defaults).

`tachyk` encrypts Kubernetes `Secret` objects (and any additional configured resource prefixes) at rest using pure-Rust envelope encryption before values are persisted to `tachyk-store`, WAL segments, or snapshots.

## Architecture

1. **Per-secret random DEK and nonce**: Every `Secret` write generates a fresh 256-bit Data Encryption Key (DEK) and 96-bit random nonce via `aws-lc-rs`.
2. **AEAD encryption with resource-bound AAD**: The secret payload is encrypted with `AES-256-GCM` (default) or `ChaCha20-Poly1305`. Associated Data (AAD) binds the ciphertext to the exact store resource key (including namespace and name), provider name, key ID, and cipher suite so ciphertext cannot be transplanted across namespaces or keys.
3. **Versioned envelope format**: Encrypted values are stored under the versioned prefix:
   ```text
   tachyk:enc:v1:<provider>:<key_id>:<cipher>:<b64_wrapped_dek>:<b64_nonce>:<b64_ciphertext>
   ```
4. **Memory hygiene**: All 256-bit DEK and KEK buffers (`SecretKeyBytes`) are held in hardened secret memory (`memfd_secret(2)` pages when available, otherwise `mlock`ed `MADV_DONTDUMP` memory, which is weaker because it remains in the kernel direct map; the fallback is logged once and reported by `tachyk doctor`) and securely zeroized on drop (see [kernel tuning](kernel-tuning.md#10-memfd_secret-key-storage-roadmap-34)).
5. **Pluggable `KmsProvider` backends**:
   - `LocalKekProvider`: Multi-key in-process KEK provider loaded from a standalone key file or a Kubernetes `EncryptionConfiguration` YAML/JSON file.
   - `KmsV2UnixSocketProvider`: Kubernetes KMS v2 compatible Unix domain socket provider with health checks (`status`) and a bounded zeroizing DEK cache.

## Quick Start

In builds from the current source, `tachyk serve` enables AES-256-GCM Secrets
encryption by default. If neither `--encryption-provider-config` nor
`--secrets-encryption-key-file` is given, it generates
`<data-dir>/secrets.key` (mode `0600`) on first start and reuses that key on
later starts. Keep a secure copy of this key separately from your cluster data:
encrypted Secrets cannot be read without it. Follow the steps below to use a key
you generate yourself, an `EncryptionConfiguration`, or KMS v2 instead.

### 1. Generate a 256-bit KEK

```bash
tachyk secrets keygen \
  --out /etc/tachyk/secrets-kek-v1.key \
  --cipher aes-256-gcm \
  --key-id key-v1 \
  --write-config /etc/tachyk/encryption-config.yaml
```

The key file is created with strict `0600` permissions.

### 2. Start `tachyk serve` with Secrets encryption enabled

Using a Kubernetes `EncryptionConfiguration` file (recommended for multi-key rotation and KMS v2):

```bash
tachyk serve \
  --k8s-http 127.0.0.1:6443 --rbac --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt \
  --encryption-provider-config /etc/tachyk/encryption-config.yaml
```

Or using a standalone 256-bit key file (or `TACHYK_SECRETS_ENCRYPTION_KEY_FILE`):

```bash
tachyk serve \
  --k8s-http 127.0.0.1:6443 --rbac --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt \
  --secrets-encryption-key-file /etc/tachyk/secrets-kek-v1.key
```

## `EncryptionConfiguration` Format

`tachyk` accepts standard Kubernetes `apiserver.config.k8s.io/v1` `EncryptionConfiguration` files in YAML or JSON:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
      - aesgcm:
          keys:
            - name: key-v2
              secretFile: /etc/tachyk/secrets-kek-v2.key
            - name: key-v1
              secretFile: /etc/tachyk/secrets-kek-v1.key
      - identity: {}
```

- The **first** provider and **first** key encrypt all new writes.
- All listed providers and keys are tried in order during reads.
- Including `identity: {}` enables transparent reading of legacy unencrypted secrets during migration. Remove `identity: {}` after rotation to enforce strict fail-closed encryption.

### KMS v2 Unix Domain Socket Provider

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
      - kms:
          apiVersion: v2
          name: external-kms
          endpoint: unix:///var/run/kmsplugin/socket.sock
          cachesize: 1000
          timeout: 3s
      - identity: {}
```

## Zero-Downtime Key Rotation

1. Generate the new KEK:
   ```bash
   tachyk secrets keygen --out /etc/tachyk/secrets-kek-v2.key --key-id key-v2
   ```
2. Place `key-v2` first in `encryption-config.yaml` while keeping `key-v1` below it as a decryption fallback.
3. Inspect current encryption state:
   ```bash
   tachyk --data-dir /var/lib/tachyk secrets status \
     --encryption-provider-config /etc/tachyk/encryption-config.yaml
   ```
4. Re-encrypt all stored secrets to `key-v2` and compact the WAL so zero plaintext or retired-key bytes remain on disk:
   ```bash
   tachyk --data-dir /var/lib/tachyk secrets rotate \
     --encryption-provider-config /etc/tachyk/encryption-config.yaml
   ```
5. Remove `key-v1` (and `identity: {}`) from `encryption-config.yaml`. All secrets remain readable under `key-v2`.
