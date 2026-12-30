# Licensing

## Open-source core

The tachyk core in [tachyk/tachyk](https://github.com/tachyk/tachyk) is licensed under the [Apache License, Version 2.0](LICENSE), and will remain under Apache-2.0. This commitment covers all code in this repository and future versions of the core published here.

You can use the core for any purpose, including commercial use and hosted services, under the terms of that license. The core never requires a license key. For platform packages, the core includes the CLI, the platform configuration schema, the base package, and the CI templates; see [Platform package editions](docs/platform-packages.md#editions).

## Enterprise Edition

tachyk Enterprise Edition is a separate, proprietary commercial product. It is developed and distributed separately, is not part of this repository, and requires a commercial license. Its terms are described in the [Enterprise License Addendum](LICENSE-ENTERPRISE.md).

The Enterprise Edition currently includes the following:

- **Dedicated-node Cells**: exclusive node pools for tenants, enforced CPU, memory, pod, and network egress quotas, and network isolation between Cells by default.
- **Runtime and cluster security**: detection and blocking of abnormal API activity and runtime threats, signed threat updates, outbound traffic filtering, secret injection for outbound connections without exposing secrets to workloads, kernel hardening, namespace sandboxes, and an emergency cluster freeze.
- **Trusted nodes and workloads**: hardware-based node attestation, workload identity, admission policies for signed and verifiable container images, and confidential containers with hardware attestation.
- **Enterprise identity**: single sign-on with OIDC and SAML, mapping of directory groups to roles, and synchronization of users and groups through SCIM.
- **Audit and compliance**: tamper-evident signed audit logs, checkpoints signed with externally managed keys, offline verification, and evaluation against NIS2, SOC 2, ISO 27001, and FIPS compliance profiles.
- **Multi-cluster federation and fleet management**: placement of workloads across clusters, automatic failover between clusters and regions, staged fleet upgrades with canary checks and rollback, and a live federation dashboard.
- **GPU scheduling**: GPU autoscaling, pre-warmed capacity, and placement based on GPU topology.
- **Bare-metal provisioning**: network boot and automated installation and cluster enrollment, including support for air-gapped environments.
- **Enterprise platform packages**: signed, hardened LTS and FIPS package channels (SPDX SBOM, OpenVEX, backported fixes), staged multi-cluster rollouts with canary checks and automatic rollback, compliance profile packages (NIS2, SOC 2, ISO 27001), Enterprise component packages (runtime security, SAML/SCIM SSO, signed audit), and air-gapped offline bundles.
- **Offline commercial licensing**: enterprise license verification without contacting an external service, and per-customer watermarks for enterprise builds.

Some of these areas also have features in the open-source core, such as basic Cells, single sign-on, workload identity, audit streaming, GPU scheduling, disaster recovery, and core platform packages (the platform package commands). Those features remain part of the core under Apache-2.0.

Commercial support and service level agreements are available under a separate agreement.

## Contributions

Contributions to the core are licensed under the [Apache License, Version 2.0](LICENSE). Contributors certify that they have the right to submit their work by signing off each commit under the [Developer Certificate of Origin 1.1](https://developercertificate.org) with `git commit -s`. No contributor license agreement (CLA) is required. See [CONTRIBUTING.md](CONTRIBUTING.md#developer-certificate-of-origin) for instructions.

## Trademarks

The tachyk name and logo are covered by the [Trademark Policy](TRADEMARKS.md).

For commercial licensing, evaluation builds, or licensing questions, contact [licensing@tachyk.dev](mailto:licensing@tachyk.dev).
