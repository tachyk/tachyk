section: Security

- **Ephemeral runner login**: Ephemeral VMs are created with a public key whose private key was discarded, so Hetzner no longer generates root passwords. Cloud-init also disables SSH password authentication and root login.
