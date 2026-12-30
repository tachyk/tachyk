# Short-Lived Credentials and Single-Use Join Tokens

tachyk minimizes credential blast radius using short-lived automatically rotated certificates and single-use, time-limited join tokens.

## Short-Lived Certificates with Automatic Rotation

`AutoRenewConfig` in `tachyk-security` provides short-lived presets backed by `CertRotator` (zero-downtime `ReloadableCertResolver` hot-reload before expiry):

| Role | Preset | Default TTL | Auto-Renew Lead Time |
| --- | --- | --- | --- |
| Serving | `AutoRenewConfig::for_serving` | 7 days | 2 days before expiry |
| Node | `AutoRenewConfig::for_node` | 24 hours | 6 hours before expiry |
| Client | `AutoRenewConfig::for_client` | 24 hours | 6 hours before expiry |

## Single-Use, Time-Limited Join Tokens

`JoinTokenStore` issues cryptographically random 256-bit tokens (`tkj_<id>.<secret>`):

- **Default TTL**: 24 hours (`DEFAULT_JOIN_TOKEN_TTL`).
- **Single-use**: `consume()` verifies the token via constant-time SHA-256 digest comparison and atomically marks it consumed so replays and concurrent duplicate joins are rejected (`JoinTokenError::AlreadyUsed`).
- **Hashed persistence**: Disk persistence (`0600`) stores only SHA-256 digests and metadata, never plaintext token secrets.
