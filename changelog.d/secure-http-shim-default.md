section: Security

- **Authenticated Kubernetes API default**: The default HttpShimConfig now requires authentication and denies requests without valid credentials. Callers that previously relied on unauthenticated access must configure authentication or explicitly disable it for local development.
