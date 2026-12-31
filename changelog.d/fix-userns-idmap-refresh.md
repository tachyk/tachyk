section: Fixed

- **Pod user namespaces**: Refreshing secret, configMap, projected, and emptyDir volumes no longer detaches the idmapped view and shifts ownership of pod-private volume files. A later idmap then showed those files as overflow uid 65534, so the container could not write its results volume.
