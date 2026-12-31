# Container Probes and HTTPS Certificate Verification

`tachyk-agent` runs the standard Kubernetes container probes (`startupProbe`, `livenessProbe`, and `readinessProbe`) and the `postStart` and `preStop` lifecycle hooks. HTTP probes support `httpGet` with `scheme: HTTP` or `scheme: HTTPS`, alongside TCP socket, gRPC, and exec probes. See [Container Runtime & Node Agent](node-agent.md) for the probe runner internals.

## HTTPS probes and the kubelet-compatible default

Like the Kubernetes kubelet, tachyk does not verify the server certificate of an HTTPS probe by default. The Kubernetes documentation states: "If scheme field is set to HTTPS, the kubelet sends an HTTPS request skipping the certificate verification." Workloads depend on this behavior because probe endpoints often serve self-signed certificates, or certificates issued for a name other than the pod IP that the probe connects to.

Without verification, the probe still uses TLS encryption, but a network-adjacent attacker who can intercept the connection between the node agent and the pod could spoof probe results. If a probe sends custom `httpHeaders`, those headers are exposed to such an attacker. Enable verification for probes that need protection against this.

The unverified default is confined to one function in the node agent, `kubelet_compatible_unverified_https_probe_client`. Static analysis allows this single exception; see [Static analysis exception for default HTTPS probes](defensive-security-ci.md#static-analysis-exception-for-default-https-probes).

## Opt-in certificate verification per probe

Each HTTPS probe or lifecycle hook can opt in to full certificate verification through pod annotations in the `probes.tachyk.dev/` namespace. When verification is enabled, rustls checks that:

- the certificate chain leads to a trusted root,
- the certificate is valid at the current time, and
- the host name matches the certificate. The name is sent as TLS SNI.

| Annotation | Value | Meaning |
| --- | --- | --- |
| `probes.tachyk.dev/<probe>-tls-verify` | `"true"` or `"false"` | Enables certificate verification for `<probe>`. `"false"` or an absent annotation keeps the kubelet-compatible default. |
| `probes.tachyk.dev/<probe>-tls-ca` | `configmap/<name>[/<key>]` or `secret/<name>[/<key>]` | Optional CA bundle used as the only trust anchors. Without it, the Mozilla root set built into the TLS stack is used. |
| `probes.tachyk.dev/<probe>-tls-server-name` | DNS name or IP address | Optional name sent as SNI and checked against the certificate instead of the probe host. Use it when the probe connects to a pod IP but the certificate is issued for a DNS name. |

`<probe>` is one of `startup`, `liveness`, `readiness`, `post-start`, or `pre-stop`.

An annotation without a container name applies to that probe in every container of the pod. To target one container, insert the container name: `probes.tachyk.dev/<container>.<probe>-tls-verify`. A container-specific annotation takes precedence over the pod-wide one.

The CA bundle is read from a ConfigMap or Secret in the pod's namespace when the pod is prepared on its node. Without a key, the `ca.crt` key is used, or the single key if the object has exactly one. The bundle must contain PEM certificates and must not be larger than 1 MiB. Because the bundle is read once when the pod starts, restart the pod after rotating the CA bundle.

### Example

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: payments
  annotations:
    probes.tachyk.dev/readiness-tls-verify: "true"
    probes.tachyk.dev/readiness-tls-ca: configmap/payments-probe-ca
    probes.tachyk.dev/readiness-tls-server-name: payments.internal
    probes.tachyk.dev/liveness-tls-verify: "true"
spec:
  containers:
    - name: payments
      image: registry.example.com/payments:1.4.0
      readinessProbe:
        httpGet:
          path: /readyz
          port: 8443
          scheme: HTTPS
      livenessProbe:
        httpGet:
          path: /healthz
          port: 8443
          scheme: HTTPS
```

In this example the readiness probe trusts only the CA bundle in ConfigMap `payments-probe-ca` and checks the certificate against `payments.internal`. The liveness probe verifies the certificate against the built-in public roots and the probe host.

## Fail-closed configuration errors

A probe fails, and never falls back to an unverified connection, when its TLS annotations are inconsistent or cannot be resolved. This includes:

- a `tls-verify` value other than `"true"` or `"false"`,
- `tls-ca` or `tls-server-name` without `tls-verify: "true"`,
- a CA bundle reference that is malformed, points to a missing ConfigMap or Secret, names a missing key, or does not contain PEM certificates,
- an invalid `tls-server-name`.

The probe result message names the configuration error.

## Native probe configuration

Pods created through the native runtime carry probes in `TACHYK_PROBES_JSON` and lifecycle hooks in `TACHYK_LIFECYCLE_JSON`. An `HttpGet` action accepts an optional `tls` object with the fields `verify` (boolean), `ca_pem` (PEM CA bundle), `server_name` (string), and `config_error` (string). Omitting `tls` keeps the kubelet-compatible default.
