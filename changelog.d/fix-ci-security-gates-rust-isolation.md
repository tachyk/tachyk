section: Fixed

- **CI security gate isolation**: The required dependency audit and attack
  regression test jobs use private Cargo and Rustup homes, like the other Linux
  Rust jobs.
