section: Fixed

- **Exec probes and lifecycle hooks**: Probe and lifecycle exec commands are passed to `crun exec` without a `--` separator, which crun treated as the executable name. Exec liveness probes, readiness probes, and postStart/preStop exec hooks now run inside the container.
