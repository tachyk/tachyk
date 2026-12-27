# Built-in OCI Registry Mirror and Air-Gap Image Bundles

`tachyk` includes a pure-Rust OCI Distribution Spec v2 pull-through cache and
registry mirror server (`tachyk registry serve`), together with standard OCI
Image Layout v1.0.0 tar bundle export and import (`tachyk image export` /
`tachyk image import`) for air-gapped clusters.

## Architecture

- **OCI Distribution v2 HTTP server** (`GET/HEAD /v2/`,
  `/v2/<name>/manifests/<reference>`, `/v2/<name>/blobs/<digest>`,
  `/v2/_catalog`) built directly on `hyper` inside `tachyk-agent`.
- **Content-addressed SHA-256 disk storage**: blobs and manifests are stored
  atomically under `<cache-dir>/blobs/sha256/<hex>` with strict SHA-256
  digest verification before caching or serving. Corrupted upstream blobs or
  manifests are rejected with `502 Bad Gateway` and never written to cache.
- **Single-flight deduplication**: concurrent pulls of the same uncached blob
  or manifest share a single upstream HTTP request.
- **Bounded disk quota with LRU eviction**: `--max-cache-bytes` caps total
  on-disk blob usage (default 10 GiB) and evicts least-recently-used blobs
  automatically when the quota is exceeded.
- **Upstream rewrite rules & Bearer authentication**: repeatable
  `--mirror <host>=<upstream>` rules rewrite registry hosts (and support
  `?ns=<host>` mirror routing), with automatic `WWW-Authenticate: Bearer`
  token exchange and token caching.
- **Air-gapped offline mode**: `--offline` serves exclusively from the local
  cache and never makes outbound network requests.

## Running the Registry Mirror

Start a pull-through cache on a control-plane or dedicated cache node:

```bash
tachyk registry serve \
  --bind 0.0.0.0:5000 \
  --cache-dir /var/lib/tachyk/registry-cache \
  --max-cache-bytes 21474836480 \
  --mirror docker.io=https://registry-1.docker.io \
  --mirror ghcr.io=https://ghcr.io
```

Point worker nodes to the mirror so every image pull checks the cluster cache
first and falls back to upstream registries only if the mirror is unreachable:

```bash
tachyk join --url 10.0.0.10:7000 --registry-mirror http://10.0.0.10:5000
```

The same flag is supported on `tachyk agent` and `tachyk image pull` (or via
`TACHYK_REGISTRY_MIRROR`).

## Air-Gapped Bundle Export and Import

1. On a connected host, export one or more images into a standard OCI Image
   Layout v1.0.0 tar archive:

```bash
tachyk image export alpine:3.20 ghcr.io/org/app:v1 -o airgap-bundle.tar
```

2. Transfer `airgap-bundle.tar` to the air-gapped environment and import it
   into the mirror cache. Every manifest, config, and layer blob is verified
   against its SHA-256 digest before being committed:

```bash
tachyk image import airgap-bundle.tar --cache-dir /var/lib/tachyk/registry-cache
```

3. Start the mirror in strict offline mode:

```bash
tachyk registry serve \
  --bind 0.0.0.0:5000 \
  --cache-dir /var/lib/tachyk/registry-cache \
  --offline
```

## Prometheus Metrics

The mirror exposes Prometheus metrics at `GET /metrics` (and shares its
process-wide counters with the Kubernetes API shim `/metrics` endpoint):

| Metric | Type | Description |
| --- | --- | --- |
| `tachyk_registry_mirror_hits_total` | counter | Cumulative cache hits served directly from local disk |
| `tachyk_registry_mirror_misses_total` | counter | Cumulative cache misses |
| `tachyk_registry_mirror_bytes_served_total` | counter | Cumulative bytes served to clients |
| `tachyk_registry_mirror_cache_bytes` | gauge | Current total size in bytes of blobs in the local cache |
