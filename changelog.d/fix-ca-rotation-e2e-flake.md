section: Fixed

- **CI tests**: The three-node mTLS CA rotation test reserves distinct loopback ports, restarts the initial cluster if another process takes a port, uses longer bounded waits, captures node output on failure, and stops all server processes when the test exits.
