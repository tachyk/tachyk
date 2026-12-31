section: Fixed

- **CI Rust commands**: Linux Rust jobs use private copies of Rustup and its
  Cargo and compiler proxies, so concurrent installations and cache cleanup
  on the same host cannot make these commands disappear.
