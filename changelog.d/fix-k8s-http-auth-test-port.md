section: Fixed

- **Kubernetes API authentication tests**: The end-to-end tests for `--k8s-http` let the kernel assign listener ports and read the bound address from the server output, avoiding port collisions, and wait for the server to respond before checking authentication.
