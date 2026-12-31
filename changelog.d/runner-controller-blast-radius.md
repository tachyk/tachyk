section: Security

- **Ephemeral runner controller**: Deletes a Hetzner server only when it is named `eph-*`, labeled `managed_by=tachyk-runner-controller` and `role=tachyk-ephemeral-runner`, and is outside the protected server deny-list. GitHub App installation tokens are supported; the existing token remains until that App is installed. The deny-list includes the permanent server `tachyk-metrics` (`183893356`) and the controller does not modify firewall `tachyk-metrics-fw` (`12541856`). The reconciler pages through all queued runs and jobs and starts the oldest queued ephemeral jobs first.
