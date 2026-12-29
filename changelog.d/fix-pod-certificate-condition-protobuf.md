section: Fixed

- **Pod certificate requests**: Status updates decode metav1.Condition fields with the Kubernetes field numbers, so external signers can issue certificates for projected pod volumes.
