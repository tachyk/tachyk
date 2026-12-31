# OIDC / SSO Authentication and RBAC Group Mapping

The `--k8s-http` server examples on this page use mutual TLS and authentication. Create the certificates once in `/var/lib/tachyk/pki` or replace these paths with the certificates of your cluster. Connect Kubernetes clients over HTTPS with credentials, and give node agents and CLI clients the matching certificate options. See [Kubernetes API Defaults](security-and-compat.md#kubernetes-api-defaults).

`tachyk` includes a pure-Rust OpenID Connect (OIDC Core 1.0) JWT authenticator built directly into `tachyk-security` and wired into the Kubernetes HTTP API shim (`tachyk-compat`). Engineering and platform teams can authenticate `kubectl` and CI pipelines via Microsoft Entra ID, Okta, Keycloak, GitHub OIDC, or Dex without distributing static admin tokens.

## Features

- **OIDC Discovery & JWKS Caching:** Automatically discovers `jwks_uri` from `{issuer}/.well-known/openid-configuration`, caches signing keys with a 5-minute TTL, and transparently refreshes keys on unknown `kid` during live provider key rotations.
- **Anti-DoS Rate Limiting:** Unknown-`kid` forced refreshes are single-flight and rate-limited (10s minimum interval), while tampered signatures on known `kid`s fail immediately without consuming the refresh budget.
- **Pure-Rust Cryptography (`aws-lc-rs`):** Verifies `RS256`, `RS384`, `RS512`, `ES256` (P-256), `ES384` (P-384), and `EdDSA` (Ed25519) signatures; rejects `alg: "none"`.
- **Strict Claim Validation:** Enforces `iss`, `aud` (string or array matching `--oidc-client-id`), `exp`, `nbf` (with 60s clock-skew tolerance), `email_verified != false` when `--oidc-username-claim=email`, and arbitrary repeatable `--oidc-required-claim key=value` checks.
- **RBAC User & Group Enforcement:** Maps OIDC usernames and groups (string array or single string) with optional prefixes directly into Kubernetes `RoleBinding`, `ClusterRoleBinding`, `SelfSubjectAccessReview` (`kubectl auth can-i`), and `TokenReview`.
- **Safe Auth Fallback:** Static bootstrap tokens (`--k8s-token-file` or `TACHYK_K8S_TOKENS`) and Kubernetes `ServiceAccount` JWTs continue to work alongside OIDC; `X-Remote-User` proxy trust is automatically disabled whenever OIDC is enabled.

## CLI Flags (`tachyk serve`)

| Flag | Environment Variable | Default | Description |
| --- | --- | --- | --- |
| `--oidc-issuer-url <URL>` | `TACHYK_OIDC_ISSUER_URL` | none | OIDC issuer URL (enables OIDC auth when paired with `--oidc-client-id`). |
| `--oidc-client-id <ID>` | `TACHYK_OIDC_CLIENT_ID` | none | Expected OAuth2/OIDC client ID checked against the JWT `aud` claim. |
| `--oidc-username-claim <CLAIM>` | `TACHYK_OIDC_USERNAME_CLAIM` | `sub` | JWT claim mapped to the Kubernetes username (commonly `email` or `preferred_username`). |
| `--oidc-username-prefix <PREFIX>` | `TACHYK_OIDC_USERNAME_PREFIX` | none | Prefix prepended to extracted usernames (e.g. `oidc:`). Pass `-` to disable prefixing explicitly. |
| `--oidc-groups-claim <CLAIM>` | `TACHYK_OIDC_GROUPS_CLAIM` | none | JWT claim holding group memberships (supports JSON array of strings or a single string). |
| `--oidc-groups-prefix <PREFIX>` | `TACHYK_OIDC_GROUPS_PREFIX` | none | Prefix prepended to each group name (e.g. `oidc:`). |
| `--oidc-required-claim <K=V>` | `TACHYK_OIDC_REQUIRED_CLAIM` | none | Repeatable `key=value` claim that must match in the JWT payload. |
| `--oidc-ca-file <PATH>` | `TACHYK_OIDC_CA_FILE` | none | Optional custom PEM CA bundle for HTTPS connections to private/self-hosted OIDC providers. |

## Provider Examples

### Microsoft Entra ID (Azure AD)

```bash
tachyk serve \
  --k8s-http 0.0.0.0:6443 --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt \
  --rbac \
  --oidc-issuer-url "https://login.microsoftonline.com/<TENANT_ID>/v2.0" \
  --oidc-client-id "<APP_CLIENT_ID>" \
  --oidc-username-claim "preferred_username" \
  --oidc-username-prefix "entra:" \
  --oidc-groups-claim "groups" \
  --oidc-groups-prefix "entra:" \
  --oidc-required-claim "tid=<TENANT_ID>"
```

### Okta

```bash
tachyk serve \
  --k8s-http 0.0.0.0:6443 --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt \
  --rbac \
  --oidc-issuer-url "https://<YOUR_ORG>.okta.com/oauth2/default" \
  --oidc-client-id "<OKTA_CLIENT_ID>" \
  --oidc-username-claim "email" \
  --oidc-username-prefix "okta:" \
  --oidc-groups-claim "groups" \
  --oidc-groups-prefix "okta:"
```

### Keycloak (with custom internal CA)

```bash
tachyk serve \
  --k8s-http 0.0.0.0:6443 --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt \
  --rbac \
  --oidc-issuer-url "https://keycloak.internal.example.com/realms/platform" \
  --oidc-client-id "tachyk-kubectl" \
  --oidc-username-claim "email" \
  --oidc-username-prefix "oidc:" \
  --oidc-groups-claim "groups" \
  --oidc-groups-prefix "oidc:" \
  --oidc-ca-file "/etc/tachyk/keycloak-ca.pem"
```

### GitHub Actions OIDC (CI/CD Deployments)

```bash
tachyk serve \
  --k8s-http 0.0.0.0:6443 --tls-cert /var/lib/tachyk/pki/server.crt --tls-key /var/lib/tachyk/pki/server.key --tls-client-ca /var/lib/tachyk/pki/ca.crt \
  --rbac \
  --oidc-issuer-url "https://token.actions.githubusercontent.com" \
  --oidc-client-id "https://k8s.example.com" \
  --oidc-username-claim "sub" \
  --oidc-username-prefix "github:" \
  --oidc-required-claim "repository_owner=acme-org"
```

## Configuring `kubectl` with `kubelogin` (`kubectl oidc-login`)

Install [int128/kubelogin](https://github.com/int128/kubelogin) and configure your `~/.kube/config` user entry:

```yaml
apiVersion: v1
kind: Config
clusters:
  - name: tachyk-prod
    cluster:
      server: https://api.k8s.example.com:6443
      certificate-authority: /etc/tachyk/ca.pem
contexts:
  - name: tachyk-prod
    context:
      cluster: tachyk-prod
      user: oidc-user
current-context: tachyk-prod
users:
  - name: oidc-user
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1beta1
        command: kubectl
        args:
          - oidc-login
          - get-token
          - --oidc-issuer-url=https://keycloak.internal.example.com/realms/platform
          - --oidc-client-id=tachyk-kubectl
          - --oidc-extra-scope=email
          - --oidc-extra-scope=profile
          - --oidc-extra-scope=groups
```

## Mapping OIDC Groups to Kubernetes RBAC

Bind prefixed OIDC groups (or individual prefixed users) with standard `ClusterRoleBinding` and namespaced `RoleBinding` manifests:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: platform-admins-oidc
subjects:
  - kind: Group
    name: oidc:platform-admins
    apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: ClusterRole
  name: cluster-admin
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: team-a-developers
  namespace: team-a
subjects:
  - kind: Group
    name: oidc:team-a-devs
    apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: ClusterRole
  name: edit
  apiGroup: rbac.authorization.k8s.io
```

Verify effective permissions with:

```bash
kubectl auth can-i create deployments -n team-a
```
