section: Fixed

- **Pod user namespaces**: When the kernel cannot idmap an overlay root filesystem, the agent now replaces the rebuilt overlay with an idmapped copy. The rebuilt overlay root directory rejected writes from the pod user namespace with `Permission denied`, so a container with `readOnlyRootFilesystem: false` could not create a file in `/`.
