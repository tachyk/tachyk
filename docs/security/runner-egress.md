# Runner Egress Controls

tachyk restricts outbound network access with StepSecurity on GitHub-hosted runners and defines an egress allowlist for dedicated self-hosted release runners (`hetzner-1`, `hetzner-2`, `hetzner-3`).

## Pull Request Runners

All Linux pull-request jobs, including cargo vet and reproducible builds, run on ephemeral Hetzner VMs (`tachyk-ephemeral` or `tachyk-ephemeral-light`); trusted events run on persistent Hetzner runners. The `check` and `dco` jobs in `.github/workflows/ci.yml` also contain pinned `step-security/harden-runner` (`egress-policy: block`) steps. These steps are conditional on `runner.environment == 'github-hosted'` and are skipped on the Hetzner runners. Only explicitly listed HTTPS endpoints (`github.com`, `api.github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, `static.rust-lang.org`, `crates.io`, `index.crates.io`, `static.crates.io`) are permitted.

## Self-Hosted Release Runners (Hetzner)

Release jobs run exclusively on trusted tags (`v*`) via the protected `release` GitHub environment on dedicated Hetzner hosts. The following reference `nftables` egress allowlist is intended for each runner host; this repository change documents it but does not apply it to the hosts. The policy:

- Blocks cloud metadata (`169.254.169.254/32`, `fe80::/10`) and RFC1918 lateral movement.
- Permits DNS (UDP/TCP 53) and NTP (UDP 123) only to the configured resolvers.
- Permits outbound TCP 443 only to resolved IP sets for:
  - GitHub Actions and API (`github.com`, `api.github.com`, `objects.githubusercontent.com`, `pipelines.actions.githubusercontent.com`, `results-receiver.actions.githubusercontent.com`)
  - Rust and Zig toolchains (`static.rust-lang.org`, `crates.io`, `index.crates.io`, `static.crates.io`, `ziglang.org`)
  - Sigstore / Cosign transparency (`fulcio.sigstore.dev`, `rekor.sigstore.dev`, `tuf-repo-cdn.sigstore.dev`)
- Drops and logs all other outbound connections.

### Reference `nftables` Policy

```nft
table inet tachyk_runner_egress {
  set allowed_v4 {
    type ipv4_addr
    flags interval
    # Populated periodically by runner-egress-refresh timer from the allowlist above
  }

  chain output {
    type filter hook output priority 0; policy drop;
    oifname "lo" accept
    ct state established,related accept
    ip daddr 169.254.169.254 drop
    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } drop
    udp dport { 53, 123 } accept
    tcp dport 53 accept
    tcp dport 443 ip daddr @allowed_v4 accept
    limit rate 5/minute log prefix "tachyk-egress-drop: "
  }
}
```
