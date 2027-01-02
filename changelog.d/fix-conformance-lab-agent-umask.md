section: Fixed

- **Conformance lab**: The control-plane script restores its original umask after writing the private admin kubeconfig, so the agent and network processes no longer inherit `077`. The kubeconfig remains accessible only to root.
