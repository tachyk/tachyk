section: Fixed

- **Pod user namespaces**: Creating a missing `subPath` or `subPathExpr` directory now happens on the underlying pod-private volume instead of the idmapped view. Host mkdir on the idmapped view failed with EOVERFLOW, so a container whose expanded subpath did not exist yet could not start.
