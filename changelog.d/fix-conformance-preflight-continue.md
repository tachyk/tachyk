section: Fixed

- **Conformance lab**: A failed DNS preflight is retried once. If it still fails, the lab logs a warning and runs the full conformance suite so that its results and failed specs are recorded.
