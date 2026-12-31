section: Fixed

- **Raft listener startup**: `tachyk serve` now binds its Raft peer address before
  exposing the client API and exits with an error if that address is unavailable
  or the Raft task stops unexpectedly. Previously, the error was ignored and the
  server continued running without participating in Raft or publishing its
  failure domain.
- **Failure-domain tests**: The three-voter tests use the same port allocator as
  the CI test servers, selecting ports outside the default ephemeral range so
  outgoing connections cannot take them before the servers start.
