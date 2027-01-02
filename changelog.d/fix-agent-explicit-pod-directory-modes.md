section: Fixed

- **Node agent**: Pod, container, root filesystem, and volume parent directories now receive explicit traversal permissions, so workloads start even when the agent runs with umask `077`. Secret permissions remain unchanged.
