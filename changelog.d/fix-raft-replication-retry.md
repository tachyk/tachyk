section: Fixed

- **Raft replication**: The leader retries a failed replication round for the same log entries, within the proposal deadline, instead of immediately returning a no-quorum error. This prevents writes issued right after adding a voter from failing while the new voter is catching up.
