section: Security

- **Platform package CI templates**: Generated and checked-in GitHub Actions templates pin `actions/checkout` to a commit SHA, run untrusted `pull_request` validation on ephemeral GitHub-hosted runners, drop persisted checkout credentials in the read-only validation workflow, pass the `workflow_dispatch` target input through an environment variable, and validate `spec.ci.configPath`, `spec.ci.runner`, and `spec.gitops.branch` before embedding them in generated pipelines.

