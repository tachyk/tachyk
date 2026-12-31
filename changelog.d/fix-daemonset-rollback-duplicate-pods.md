section: Fixed

- **DaemonSet rollback**: Concurrent DaemonSet reconciles no longer create two
  replacement pods on the same node, so a rollback keeps at most
  maxUnavailable pods unavailable.
