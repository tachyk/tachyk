section: Fixed

- **In-place pod resize reaches running containers**: Updating a pod through the `pods/resize` subresource changed the Kubernetes pod spec and status, but an already bridged native pod only received live volume updates. The node agent therefore never saw the new container resources, and cgroup limits stayed at their original values. The conformance resize test timed out because `cpu.max` stayed `max 100000` and `memory.max` stayed `max`. Resource changes are now copied onto the native pod so the agent can apply them to running containers.
