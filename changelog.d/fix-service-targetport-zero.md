section: Fixed

- **Services**: A service `targetPort` of 0 is treated as unset and defaults to the service port, so ClusterIP traffic reaches the backend pod port instead of being refused.
