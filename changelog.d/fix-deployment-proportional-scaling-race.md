section: Fixed

- **Deployment proportional scaling**: Concurrent Deployment reconciles no longer
  redistribute ReplicaSet replicas from a partial proportional scale, so scaling
  a Deployment during a stalled rollout keeps the proportional replica shares.
- **StatefulSet scale-down**: A StatefulSet status write no longer restores a
  previous replica count, so scaling a StatefulSet to zero removes its pods.
