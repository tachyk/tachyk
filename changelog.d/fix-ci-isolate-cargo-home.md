section: Fixed

- **CI dependency isolation**: Every Linux Rust job uses a fresh private Cargo
  home, so a concurrent job saving or restoring its cache can no longer remove
  dependency sources during a build.
- **CI test servers**: The defensive security jobs allocate separate local
  server ports and verify that their own server owns them, so concurrent jobs
  on the same host no longer collide.
- **CI compiler isolation**: Linux Rust jobs use private Rustup homes and pinned
  compilers, preventing concurrent jobs from interfering with compiler
  installation, including the dependency audits of fuzz targets.
