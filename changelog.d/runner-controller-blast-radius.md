section: Security

- **Ephemeral runner controller**: Deletes a Hetzner server only when it is named `eph-*`, labeled `managed_by=tachyk-runner-controller` and `role=tachyk-ephemeral-runner`, and is outside the protected server deny-list. GitHub App installation tokens are supported; the existing token remains until that App is installed.
