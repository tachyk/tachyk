section: Fixed

- **Raft peer latency**: Raft listeners re-enable TCP quick ACK after each received frame on both plain TCP and mTLS connections, restoring the behavior lost when frame reading was generalized.
