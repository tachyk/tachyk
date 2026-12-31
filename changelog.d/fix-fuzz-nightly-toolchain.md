section: Fixed

- **Fuzzing CI**: Both cargo-fuzz jobs explicitly select the pinned nightly
  compiler, so concurrent jobs on shared persistent runners can no longer
  switch the fuzzing builds to stable Rust.
