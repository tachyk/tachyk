section: Fixed

- **CRD OpenAPI publishing**: Publish `x-kubernetes-preserve-unknown-fields: true` on CustomResourceDefinition OpenAPI v2 and v3 schemas only when the CRD's `openAPIV3Schema` explicitly declares it, matching Kubernetes `CustomResourcePublishOpenAPI` conformance.
