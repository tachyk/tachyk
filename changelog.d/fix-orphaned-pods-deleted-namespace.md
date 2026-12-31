section: Fixed

- **Namespace deletion**: The namespace is marked as terminating before its
  resources are removed. Pods created concurrently by a controller during
  deletion are removed, and a periodic cleanup removes Pods left in deleted
  namespaces.
