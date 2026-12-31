section: Fixed

- **Raft tests**: CLI tests use operating-system-assigned server ports, and the mTLS cluster test allocates Raft ports outside the default ephemeral range, preventing intermittent startup failures caused by port collisions.
