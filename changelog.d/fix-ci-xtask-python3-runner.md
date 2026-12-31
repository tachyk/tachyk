section: Fixed

- **CI tests**: The defensive test-server regression checks and the actionlint
  self-repository wrapper run without a host Python interpreter, so `cargo test`
  no longer fails on persistent runners that do not provide `python3`.
