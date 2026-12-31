section: Fixed

- **preStop hooks**: The node agent keeps a pod network namespace and work directory until the pod has finished shutting down. A graceful delete removes the native pod record before `preStop` runs, and a concurrent reconcile or a second stop could otherwise delete the namespace while the hook still needed it, so the hook failed with `Network unreachable`.
