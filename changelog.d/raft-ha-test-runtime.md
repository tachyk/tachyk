section: Fixed

- **Raft elections under slow disk writes**: A voter persists a new term and its granted vote in a single durable write, reducing election latency.
- **Raft high-availability tests**: The multi-node failover and partition tests run on a multi-threaded runtime, as the server does, so slow disk synchronization no longer blocks the whole test cluster and causes initial writes to fail.
